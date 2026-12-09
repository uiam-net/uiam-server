package net.uiam.authn.controller

import jakarta.servlet.http.HttpServletResponse
import org.springframework.context.event.EventListener
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.domain.entity.ApplicationKeyEntity
import net.uiam.authn.domain.resp.ApplicationKeyResp
import net.uiam.authn.event.ApplicationJwksCacheEvictEvent
import net.uiam.authn.service.IApplicationKeyInternalService
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.IApplicationService
import net.uiam.authn.util.JwkConverter
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

/**
 * 应用级 JWKS 公钥端点控制器
 * 提供应用的公钥列表，用于验证 JWT Token
 *
 * 077 修复（2026-09-02）：
 * - 响应带 `Cache-Control: max-age=300, must-revalidate`，资源侧缓存时长有据可依；
 * - 进程内缓存（appId → keys，TTL 300s 与 Cache-Control 对齐），消除每请求查库；
 *   轮换事件即时失效（[onEvict]），TTL 兜底多实例延迟。
 *
 * @author UIAM Team
 */
@RestController
@RequestMapping("/oauth2")
class ApplicationJwksController(
    private val applicationKeyService: IApplicationKeyService,
    private val internalService: IApplicationKeyInternalService,
    private val applicationService: IApplicationService
) {

    companion object {
        const val CACHE_CONTROL = "max-age=300, must-revalidate"
        const val CACHE_TTL_SECONDS = 300L
    }

    private class CacheEntry(val keys: List<ApplicationKeyResp>, val expiresAt: Instant)

    private val jwksCache = ConcurrentHashMap<Long, CacheEntry>()

    private fun resolveAppInternalId(appIdentifier: String): Long {
        val application = applicationService.getById(appIdentifier)
            ?: applicationService.getByCode(appIdentifier)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "Application not found: $appIdentifier")

        return application.internalId
            ?: throw IllegalArgumentException("Application internal ID not available: $appIdentifier")
    }

    @GetMapping("/jwks.json")
    fun getJwks(@RequestParam appId: String, response: HttpServletResponse): JwksResponse {
        response.setHeader("Cache-Control", CACHE_CONTROL)

        val internalAppId = resolveAppInternalId(appId)
        val keys = visibleKeysCached(internalAppId)

        return JwksResponse(keys = keys.map { it.toJWK() })
    }

    @GetMapping("/jwks/{appId}/{kid}")
    fun getJwk(
        @PathVariable appId: String,
        @PathVariable kid: String,
        response: HttpServletResponse
    ): JwkResponse {
        response.setHeader("Cache-Control", CACHE_CONTROL)

        val internalAppId = resolveAppInternalId(appId)
        val keyEntity = internalService.findByAppIdAndKid(internalAppId, kid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "Key not found: appId=$appId, kid=$kid")

        return JwkResponse(keys = listOf(keyEntity.toJWK()))
    }

    /** findVisibleKeys 已含 ACTIVE+PASSIVE（轮换宽限窗口双 kid 并存），按 appId 缓存 */
    private fun visibleKeysCached(appId: Long): List<ApplicationKeyResp> {
        val cached = jwksCache[appId]
        if (cached != null && cached.expiresAt.isAfter(Instant.now())) {
            return cached.keys
        }
        val keys = applicationKeyService.findVisibleKeys(appId)
        jwksCache[appId] = CacheEntry(keys, Instant.now().plusSeconds(CACHE_TTL_SECONDS))
        return keys
    }

    /** 轮换事件：失效对应应用（null=全量）的 JWKS 缓存 */
    @EventListener
    fun onEvict(event: ApplicationJwksCacheEvictEvent) {
        if (event.appId == null) {
            jwksCache.clear()
        } else {
            jwksCache.remove(event.appId)
        }
    }
}

data class JwksResponse(
    val keys: List<JWK>
)

data class JwkResponse(
    val keys: List<JWK>
)

data class JWK(
    val kty: String = "RSA",
    val kid: String,
    val use: String = "sig",
    val alg: String = "RS256",
    val n: String,
    val e: String
)

/**
 * 把 [ApplicationKeyEntity] 转换为对外 JWKS 用的 [JWK]。
 *
 * 直接基于数据库里存储的 PEM 公钥计算标准 JWK 的 n/e，确保与外部消费者
 * （如 Higress 网关、Spring Security Resource Server）能正确离线验签。
 */
fun ApplicationKeyEntity.toJWK(): JWK {
    val params = JwkConverter.toPublicJwkParams(
        publicKeyPem = this.publicKey,
        kid = this.kid,
        algorithm = this.algorithm
    )
    return JWK(kty = params.kty, kid = params.kid, use = params.use, alg = params.alg, n = params.n, e = params.e)
}

/**
 * 把 [ApplicationKeyResp] 转换为对外 JWKS 用的 [JWK]。
 *
 * 与 [ApplicationKeyEntity.toJWK] 行为一致，仅数据来源不同（DTO 可能缺少私钥字段，
 * 但 JWKS 端点本就只对外暴露公钥）。
 */
fun ApplicationKeyResp.toJWK(): JWK {
    val publicKey = this.publicKey
        ?: throw IllegalArgumentException("ApplicationKeyResp has no public key: kid=${this.kid}")
    val params = JwkConverter.toPublicJwkParams(
        publicKeyPem = publicKey,
        kid = this.kid ?: throw IllegalArgumentException("ApplicationKeyResp has no kid"),
        algorithm = this.algorithm ?: "RS256"
    )
    return JWK(kty = params.kty, kid = params.kid, use = params.use, alg = params.alg, n = params.n, e = params.e)
}
