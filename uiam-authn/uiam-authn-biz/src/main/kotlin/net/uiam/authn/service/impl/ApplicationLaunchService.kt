package net.uiam.authn.service.impl

import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import org.springframework.stereotype.Service
import net.uiam.authn.domain.UserLaunchContext
import net.uiam.authn.domain.enums.AppProtocol
import net.uiam.authn.domain.resp.ApplicationLaunchResp
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IApplicationLaunchService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.protocol.storage.DefaultProtocolStorageFactory
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.UUID

/**
 * 应用 SSO 启动服务实现（app-protocol-adapter Task 5/6）
 *
 * 协议分发（前端拿 [ApplicationLaunchResp] 自行处理，服务端不做 302）：
 * - OIDC → REDIRECT `/oauth2/authorize?client_id&response_type=code&redirect_uri&scope&state`。
 *   scope=`openid` + 应用 allowedScopes 前 5 个（去重、保序、空格分隔；编码在 query 拼接时整体做，
 *   scope 值内空格是合法分隔符）；redirect_uri 取应用注册列表第一项（实体缺失时按 uuid 回查仓储兜底），
 *   未注册则省略该参数（由授权服务端取注册默认值）。
 *   customData 含 `loginInitiateUrl`（模板 default_paths 渲染产物）时优先直接返回该 SP 入口 URL
 *   （IdP-initiated；SP 侧语义由 SP 自理，spec §4.1），不生成 state。
 *   state（uuid v4）以 key=`launch:{state}`、value=appId、TTL 5min 存入
 *   [DefaultProtocolStorageFactory.getDefaultStorage]：state 为 SP 侧回程校验参数，由 SP 消费
 *   （uiam 不再回收）；uiam 侧 KV 存储仅为留痕/审计，`IProtocolStorage` KV 扩展为 P2 SAML 预留。
 * - LINK → REDIRECT homeUrl（T4 模板实例化时由 default_paths.launchUrl 渲染联动写入）；
 *   未配置 → 不可启动。
 * - HEADER → REDIRECT homeUrl（oauth2-proxy 反代场景，由 homeUrl 进入门户）；未配置 → 不可启动。
 * - SAML / LDAP_SERVER → 不可启动（后续版本提供）；未知协议 fail-closed。
 *
 * `tenantId`/`user` 本任务先随契约传递（后续组装授权端点绝对地址 / login_hint 时消费）。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
@Service
open class ApplicationLaunchService(
    private val applicationRepository: ApplicationRepository,
    private val protocolStorageFactory: DefaultProtocolStorageFactory,
) : IApplicationLaunchService {

    private val objectMapper = JsonMapper.builder().findAndAddModules().build()

    override fun launch(tenantId: String, app: ApplicationEntity, user: UserLaunchContext): ApplicationLaunchResp {
        return when (AppProtocol.fromCode(app.protocol)) {
            AppProtocol.OIDC -> launchOidc(app)
            AppProtocol.LINK -> launchViaHomeUrl(app)
            AppProtocol.HEADER -> launchViaHomeUrl(app)
            AppProtocol.SAML, AppProtocol.LDAP_SERVER ->
                throwError(ErrorCodeEnum.APPLICATION_NOT_LAUNCHABLE, "该协议启动将在后续版本提供")
            null -> throwError(ErrorCodeEnum.APPLICATION_NOT_LAUNCHABLE, "未知应用协议: ${app.protocol}")
        }
    }

    // ================================ Internal ================================

    /**
     * OIDC：customData 含 `loginInitiateUrl`（模板 default_paths 渲染产物）时直接返回该 SP 入口
     * URL（IdP-initiated，不经过授权端点故无 state）；否则组装授权端点 URL + state 留痕。
     */
    private fun launchOidc(app: ApplicationEntity): ApplicationLaunchResp {
        loginInitiateUrl(app)?.let { return ApplicationLaunchResp.redirect(it) }
        val state = UUID.randomUUID().toString()
        protocolStorageFactory.getDefaultStorage()
            .storeKeyValue(key = "launch:$state", value = app.id?.toString().orEmpty(), ttlSeconds = STATE_TTL_SECONDS)
        return ApplicationLaunchResp.redirect(buildAuthorizeUrl(app, state))
    }

    /** LINK / HEADER：打开配置的工作台/门户链接；未配置视为不可启动。 */
    private fun launchViaHomeUrl(app: ApplicationEntity): ApplicationLaunchResp {
        val homeUrl = app.homeUrl?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.APPLICATION_NOT_LAUNCHABLE, "应用未配置启动链接")
        return ApplicationLaunchResp.redirect(homeUrl)
    }

    private fun buildAuthorizeUrl(app: ApplicationEntity, state: String): String {
        val clientId = URLEncoder.encode(app.clientId.orEmpty(), StandardCharsets.UTF_8)
        val redirectUri = firstRedirectUri(app)?.let { URLEncoder.encode(it, StandardCharsets.UTF_8) }
        val scope = URLEncoder.encode(buildScope(app), StandardCharsets.UTF_8)
        val query = buildList {
            add("client_id=$clientId")
            add("response_type=code")
            redirectUri?.let { add("redirect_uri=$it") }
            add("scope=$scope")
            add("state=$state")
        }
        return "/oauth2/authorize?${query.joinToString("&")}"
    }

    /**
     * scope 组装：`openid` + 应用 allowedScopes 前 5 个，去重、保序、空格分隔。
     * allowedScopes 未声明/为空 → 仅 `openid`。编码在 [buildAuthorizeUrl] 拼 query 时整体做
     * （scope 值内空格是合法分隔符）。
     */
    private fun buildScope(app: ApplicationEntity): String {
        val scopes = buildList {
            add("openid")
            parseJsonArray(app.allowedScopes).filter { it.isNotBlank() }.take(SCOPE_LIMIT).forEach { add(it) }
        }.distinct()
        return scopes.joinToString(" ")
    }

    /**
     * 读应用 customData JSON 的 `loginInitiateUrl` 键（模板 default_paths 渲染写入）。
     * 缺失/空白/坏 JSON → null（回退常规授权端点链路，不拖垮启动）。
     */
    private fun loginInitiateUrl(app: ApplicationEntity): String? {
        val raw = app.customData?.takeIf { it.isNotBlank() } ?: return null
        return try {
            val node: JsonNode = objectMapper.readTree(raw)
            node.get("loginInitiateUrl")
                ?.takeIf { it.isTextual && it.asText().isNotBlank() }
                ?.asText()
        } catch (e: Exception) {
            null
        }
    }

    /** 解析 JSON 数组字符串（allowedScopes 等）；空值/坏 JSON → 空列表（同 TokenExchangeServiceImpl 惯例）。 */
    private fun parseJsonArray(json: String?): List<String> {
        if (json.isNullOrBlank()) return emptyList()
        return try {
            JacksonUtils.parseList(json, String::class.java) ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    /**
     * 取应用注册的第一个 redirect_uri；实体值为空时按 uuid 回查仓储兜底（防御半量实体）。
     * 未注册 redirect_uri 返回 null（沿用旧版语义：让授权服务端取默认值），不伪造参数。
     */
    private fun firstRedirectUri(app: ApplicationEntity): String? {
        val raw = app.redirectUris?.takeIf { it.isNotBlank() }
            ?: app.uuid?.let { applicationRepository.findAppByUuid(it)?.redirectUris?.takeIf { v -> v.isNotBlank() } }
            ?: return null
        return try {
            val node: JsonNode = objectMapper.readTree(raw)
            if (!node.isArray) return null
            node.firstOrNull { it.isTextual && it.asText().isNotBlank() }?.asText()
        } catch (e: Exception) {
            null
        }
    }

    private companion object {
        /** launch state TTL：5 分钟（够前端跳转授权端点，过期由存储自动清理）。 */
        private const val STATE_TTL_SECONDS = 300L

        /** scope 数上限：openid 之外最多带 allowedScopes 前 5 个。 */
        private const val SCOPE_LIMIT = 5
    }
}
