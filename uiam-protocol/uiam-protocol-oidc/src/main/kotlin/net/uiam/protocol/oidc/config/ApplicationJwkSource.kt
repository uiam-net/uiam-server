package net.uiam.protocol.oidc.config

import net.uiam.authn.event.ApplicationJwksCacheEvictEvent
import net.uiam.authn.service.IApplicationService
import net.uiam.core.config.EmbeddedModeProperties
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import org.slf4j.LoggerFactory
import org.springframework.context.event.EventListener
import org.springframework.stereotype.Component
import java.security.KeyFactory
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

/**
 * 应用级 JWK Source
 *
 * 根据 client_id / appCode 获取应用的 JWK Set（含私钥，供签发）。
 *
 * 008/077 修复（2026-09-02）：
 * - **进程内缓存**：此前 jwkSelector 每次调用（≈每次 token 请求）都查库；现按
 *   appId 缓存 JWKSet（TTL 默认 300s，与应用级 JWKS 的 Cache-Control 对齐），
 *   轮换事件即时失效（[onEvict]），TTL 兜底多实例间的延迟。
 * - **双 key 发布**：JWKSet 含 ACTIVE+PASSIVE（PASSIVE 排后），轮换宽限窗口内
 *   新旧 kid 并存——签名编码器按序取首个 RS256 key（=ACTIVE），验签按 kid 命中。
 */
@Component
class ApplicationJwkSource(
    private val applicationService: IApplicationService,
    private val appKeyLookup: AppKeyLookup,
    private val applicationKeyService: net.uiam.authn.service.IApplicationKeyService,
    // 嵌入式单租户配置：Spring 注入真实 bean；缺省值（关闭态）仅供单测 3 参构造兼容
    private val embeddedProperties: EmbeddedModeProperties = EmbeddedModeProperties()
) : JWKSource<SecurityContext> {

    private val logger = LoggerFactory.getLogger(ApplicationJwkSource::class.java)

    companion object {
        /** JWKSet 缓存 TTL（秒）：与 JWKS 响应的 Cache-Control max-age 对齐 */
        const val CACHE_TTL_SECONDS = 300L
    }

    private class CacheEntry(val jwkSet: JWKSet, val expiresAt: Instant)

    // appId -> 缓存的 JWKSet
    private val cache = ConcurrentHashMap<Long, CacheEntry>()

    /** JWKSource：选择器按 key 类型/算法/用途取 key（这里始终给出全集，由 selector 过滤） */
    override fun get(
        jwkSelector: com.nimbusds.jose.jwk.JWKSelector,
        context: SecurityContext
    ): List<com.nimbusds.jose.jwk.JWK> {
        return jwkSelector.select(getLoginClientJwkSet())
    }

    /**
     * 全局 jwkSource 委托入口。解析顺序：
     * - 嵌入式单租户模式（embedded.enabled=true）：不存在 system 租户，直接按内置
     *   租户登录客户端 `{tenantCode}-login-client` 的 client_id 解析；
     * - 常规多租户：沿用 "UIAM Login Client"（回退 system-login-client），两者皆空时
     *   泛化回退到第一个激活的默认登录应用（isDefaultLogin / *-login-client），
     *   覆盖未沿用 system-login-client 命名的自定义部署形态。
     * 缓存命中不查库；仅非空密钥集落缓存（TTL 300s）——空集（应用行存在但密钥尚未
     * 生成 / 登录客户端尚未由启动引导播种）不落缓存，下次调用重试（ensureActiveKey
     * 自愈后即时可读，不会被空集钉死整个 TTL）。
     */
    fun getLoginClientJwkSet(): JWKSet {
        if (embeddedProperties.enabled) {
            return getJwkSetByClientId(embeddedProperties.loginClientId())
        }
        val byCode = getJwkSetByAppCodeCached("UIAM Login Client")
        if (byCode.keys.isNotEmpty()) {
            return byCode
        }
        // 回退按 client_id 查（system-login-client 的 code 可能被改而 client_id 稳定）
        val byClientId = getJwkSetByClientId("system-login-client")
        if (byClientId.keys.isNotEmpty()) {
            return byClientId
        }
        return getJwkSetByDefaultLoginApp()
    }

    /**
     * 泛化回退：取第一个激活的默认登录应用（isDefaultLogin=true 或
     * clientId 以 -login-client 结尾）的密钥集；找不到则返回空集（不缓存，可重试）。
     */
    private fun getJwkSetByDefaultLoginApp(): JWKSet {
        return try {
            val application = applicationService.listActiveApplications()
                .firstOrNull { it.isDefaultLogin || it.clientId.endsWith("-login-client") }
            if (application != null) {
                return getJwkSetForApplication(application, "default-login clientId=${application.clientId}")
            }
            logger.warn("No default login application found for JWK fallback")
            JWKSet()
        } catch (e: Exception) {
            logger.error("Failed to get JWK set for default login application", e)
            JWKSet()
        }
    }

    /**
     * 根据 client_id 获取应用的 JWK Set
     */
    fun getJwkSetByClientId(clientId: String): JWKSet {
        try {
            val allApps = applicationService.listActiveApplications()
            val application = allApps.firstOrNull { it.clientId == clientId }

            if (application != null) {
                return getJwkSetForApplication(application, "client_id=$clientId")
            }
        } catch (e: Exception) {
            logger.error("Failed to get JWK set for client_id: $clientId", e)
        }

        logger.warn("No valid key found for client_id: $clientId")
        return JWKSet()
    }

    /**
     * 根据应用名称（appCode）获取应用的 JWK Set
     */
    fun getJwkSetByAppCode(appCode: String): JWKSet {
        return getJwkSetByAppCodeCached(appCode)
    }

    private fun getJwkSetByAppCodeCached(appCode: String): JWKSet {
        return try {
            val application = applicationService.getByCode(appCode)
                ?: run {
                    logger.warn("No application found for app_code: $appCode")
                    return JWKSet()
                }
            getJwkSetForApplication(application, "app_code=$appCode")
        } catch (e: Exception) {
            logger.error("Failed to get JWK set for app_code: $appCode", e)
            JWKSet()
        }
    }

    private fun getJwkSetForApplication(
        application: net.uiam.authn.domain.resp.ApplicationResp,
        lookupLabel: String
    ): JWKSet {
        val appId = application.internalId
            ?: run {
                logger.warn("Application {} has no internal ID", lookupLabel)
                return JWKSet()
            }

        // 缓存命中（未过期）直接返回；未命中查库并回填
        val cached = cache[appId]
        if (cached != null && cached.expiresAt.isAfter(Instant.now())) {
            return cached.jwkSet
        }

        val jwkSet = loadJwkSetForApplication(appId, lookupLabel)
        // 仅非空密钥集落缓存：空集（应用行存在但密钥尚未生成 / 未播种）缓存住会把
        // "JWKS 为空" 钉死整个 TTL（300s），阻碍 ensureActiveKey 自愈后的即时可读
        if (jwkSet.keys.isNotEmpty()) {
            cache[appId] = CacheEntry(jwkSet, Instant.now().plusSeconds(CACHE_TTL_SECONDS))
        }
        return jwkSet
    }

    private fun loadJwkSetForApplication(appId: Long, lookupLabel: String): JWKSet {
        // ACTIVE+PASSIVE 双 key（PASSIVE 排后）：轮换宽限窗口内新旧 kid 并存
        val visibleKeys = appKeyLookup.findVisibleKeys(appId)
        if (visibleKeys.isNotEmpty()) {
            val jwks = visibleKeys.mapNotNull { key -> runCatching { parseJwk(key) }.getOrNull() }
            if (jwks.isNotEmpty()) {
                logger.debug("Returning {} key(s) for {}, app_id={}", jwks.size, lookupLabel, appId)
                return JWKSet(jwks)
            }
        }

        // 无可见密钥：尝试自动开通（保持原自愈行为）
        logger.warn("No active key found for {}, attempting auto-provision", lookupLabel)
        applicationKeyService.ensureActiveKey(appId)

        return appKeyLookup.findActiveKey(appId)?.let { key ->
            runCatching { parseJwk(key) }.getOrNull()?.let { JWKSet(it) }
        } ?: JWKSet()
    }

    /** 轮换事件：失效对应应用（null=全量）的缓存，下一次取用即时反映新 kid */
    @EventListener
    fun onEvict(event: ApplicationJwksCacheEvictEvent) {
        if (event.appId == null) {
            cache.clear()
        } else {
            cache.remove(event.appId)
        }
        logger.debug("JWK Source cache evicted: appId={}, kid={}", event.appId, event.kid)
    }

    /**
     * 解析密钥为 JWK。
     *
     * key 的 kid/publicKey/privateKey/algorithm 在 schema 上为 NOT NULL，
     * 此处仅因 jOOQ 字段泛型声明为可空而需断言。
     */
    private fun parseJwk(key: AppKeyLookup.KeyInfo): com.nimbusds.jose.jwk.JWK {
        val publicKey = parsePublicKey(key.publicKey!!)
        val privateKey = parsePrivateKey(key.privateKey!!)

        // 使用公钥和私钥构建完整的 RSAKey（包含私钥用于签名）
        return com.nimbusds.jose.jwk.RSAKey.Builder(publicKey)
            .privateKey(privateKey)  // 添加私钥
            .keyID(key.kid!!)
            .algorithm(com.nimbusds.jose.JWSAlgorithm.parse(key.algorithm!!))
            .build()
    }

    /**
     * 解析 PEM 格式的公钥
     */
    private fun parsePublicKey(pem: String): RSAPublicKey {
        val publicKeyPem = pem
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replace("\\s".toRegex(), "")

        val keyBytes = java.util.Base64.getDecoder().decode(publicKeyPem)
        val keySpec = X509EncodedKeySpec(keyBytes)
        val keyFactory = KeyFactory.getInstance("RSA")

        return keyFactory.generatePublic(keySpec) as RSAPublicKey
    }

    /**
     * 解析 PEM 格式的私钥（PKCS#8）
     */
    private fun parsePrivateKey(pem: String): RSAPrivateKey {
        val privateKeyPem = pem
            .replace("-----BEGIN PRIVATE KEY-----", "")
            .replace("-----END PRIVATE KEY-----", "")
            .replace("\\s".toRegex(), "")

        val keyBytes = java.util.Base64.getDecoder().decode(privateKeyPem)
        val keySpec = PKCS8EncodedKeySpec(keyBytes)
        val keyFactory = KeyFactory.getInstance("RSA")

        return keyFactory.generatePrivate(keySpec) as RSAPrivateKey
    }
}
