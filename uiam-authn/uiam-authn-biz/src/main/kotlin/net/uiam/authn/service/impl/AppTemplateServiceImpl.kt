package net.uiam.authn.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authn.domain.entity.AppTemplateEntity
import net.uiam.authn.domain.enums.AppProtocol
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.TemplateInstantiateReq
import net.uiam.authn.domain.resp.AppTemplateResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.domain.resp.TemplateVerifyResp
import net.uiam.authn.repository.AppTemplateRepository
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IAppTemplateService
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.util.Locale

/**
 * 应用模板服务实现（app-protocol-adapter Task 3）
 *
 * - `instantiate`：模板 → [ApplicationCreateReq] 派生（grantTypes/scopes 由模板 protocol 决定，
 *   调用方不可绕过模板自行指定；redirectUris 取 config 显式值，缺省时由模板 default_paths
 *   的 redirectUri + config.domain 派生绝对地址注册，占位未渲染/domain 缺失则不注册仅 warn）
 *   → 复用 [IApplicationAdminService.createApplication] 完成创建
 *   → 把 protocol/template_code 回写到新应用，保证"从模板建的应用"与模板可追溯关联；
 *   同时把模板 default_paths 的 `{key}` 占位按 req.config 渲染（缺失键留占位）写入应用
 *   customData，launchUrl 键联动 homeUrl（Task 5 Addendum，LINK 模板启动衔接）。
 * - `verifyConfig`：保留模板存在守卫，内部委托 [TemplateVerifyService.verify] 做真实连接探测
 *   （Task 8），契约形状不变。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
@Service
@Transactional(rollbackFor = [Exception::class])
open class AppTemplateServiceImpl(
    private val templateRepository: AppTemplateRepository,
    private val applicationAdminService: IApplicationAdminService,
    private val applicationStore: ApplicationRepository,
    private val templateVerifyService: TemplateVerifyService
) : IAppTemplateService {

    private val log = LoggerFactory.getLogger(AppTemplateServiceImpl::class.java)

    // 必须与 Resp 契约同为 tools.jackson（Jackson 3）：readTree 产物直接进 AppTemplateResp，
    // 线上 HTTP 序列化器是 Jackson 3（见 AppTemplateResp 字段注释）
    private val jsonMapper = JsonMapper.builder().build()

    override fun listTemplates(): List<AppTemplateResp> {
        return templateRepository.findAll().map { it.toResp() }
    }

    override fun instantiate(tenantId: String, code: String, req: TemplateInstantiateReq): ApplicationSecretResp {
        val template = templateRepository.findByCode(code)
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "模板不存在: $code")
        throwError(
            should = !template.enabled,
            errorCode = ErrorCodeEnum.INVALID_PARAMETER,
            "模板已停用: $code"
        )

        val name = req.name?.takeIf { it.isNotBlank() } ?: template.name.orEmpty()
        val appType = req.config["appType"]?.takeIf { it.isNotBlank() } ?: "WEB"
        // default_paths 渲染一次，两处消费：派生注册 redirectUris（Fix A）+ 回写 customData/homeUrl
        val rendered = renderTemplateDefaultPaths(template.defaultPaths, req.config)
        val redirectUris = resolveRedirectUris(template, req.config, rendered)
        val (grantTypes, scopes) = deriveGrantTypesAndScopes(template)

        val createReq = ApplicationCreateReq(
            code = deriveClientCode(name = name, fallback = template.code.orEmpty()),
            name = name,
            description = null,
            appType = appType,
            redirectUris = redirectUris,
            grantTypes = grantTypes,
            scopes = scopes,
            logoUrl = template.iconUrl,
            homeUrl = null,
            privacyUrl = null,
            termsUrl = null
        )

        val secretResp = applicationAdminService.createApplication(tenantId, createReq)

        // 回写模板关联：新应用携带 protocol/template_code，launch 侧据此选择协议适配器；
        // 同时把渲染后的 default_paths 写入 customData，launchUrl 键联动 homeUrl
        // （Task 5 Addendum：T4 LINK 种子的启动衔接）。
        secretResp.id?.let { uuid ->
            val app = applicationStore.findAppByUuid(uuid)
            if (app == null) {
                log.warn(
                    "实例化应用回查失败，跳过 protocol/template_code 回写: template={}, uuid={}",
                    code, uuid
                )
            } else {
                applicationStore.updateApp(
                    app.copy(
                        protocol = template.protocol,
                        templateCode = template.code,
                        customData = rendered?.json ?: app.customData,
                        homeUrl = rendered?.launchUrl ?: app.homeUrl
                    )
                )
            }
        } ?: log.warn("实例化应用未返回 uuid，跳过 protocol/template_code 回写: template={}", code)

        log.info(
            "Instantiated application from template: template={}, tenantId={}, clientId={}",
            code, tenantId, secretResp.clientId
        )
        return secretResp
    }

    override fun verifyConfig(code: String, req: TemplateInstantiateReq): TemplateVerifyResp {
        val template = templateRepository.findByCode(code)
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "模板不存在: $code")

        // 真实连接探测（Task 8）：按模板 protocol 探活（OIDC discovery / HEADER domain /
        // LINK launchUrl / SAML 占位），网络异常已由 TemplateVerifyService 归一为 check 失败
        return templateVerifyService.verify(template, req.config)
    }

    // ================================ Private Helpers ================================

    /**
     * 派生实例化应用的注册 redirectUris（final review Fix A）：
     * 1. `config["redirectUri"]` 显式提供 → 直接采用（config 优先，覆盖模板默认）；
     * 2. 模板 default_paths 含 `redirectUri` → 已是绝对 URL 原样；`/` 开头的相对路径拼
     *    归一化后的 `config["domain"]`（[normalizeTemplateDomain]，与试连探测同一来源）；
     * 3. 占位符未渲染（缺 config 键）/ domain 缺失非法 / 路径形态非法 → 不注册（返回空列表）
     *    并 warn 点名模板——绝不注册半成品 URI（launch 侧取不到注册项时沿用授权服务端默认值的旧语义）。
     */
    private fun resolveRedirectUris(
        template: AppTemplateEntity,
        config: Map<String, String>,
        rendered: RenderedTemplatePaths?
    ): List<String> {
        config["redirectUri"]?.takeIf { it.isNotBlank() }?.let { return listOf(it) }
        val path = rendered?.redirectUri ?: return emptyList()
        if (hasUnrenderedPlaceholder(path)) {
            log.warn(
                "模板 default_paths.redirectUri 占位符未渲染（缺少对应配置键），跳过 redirectUri 注册: template={}, redirectUri={}",
                template.code, path
            )
            return emptyList()
        }
        if (path.startsWith("http://") || path.startsWith("https://")) return listOf(path)
        if (!path.startsWith("/")) {
            log.warn(
                "模板 default_paths.redirectUri 既非绝对 URL 也非以 / 开头的相对路径，跳过注册: template={}, redirectUri={}",
                template.code, path
            )
            return emptyList()
        }
        val domain = normalizeTemplateDomain(config["domain"])
        if (domain == null) {
            log.warn(
                "domain 未配置或非法，无法派生模板默认 redirectUri，跳过注册: template={}, redirectUri={}",
                template.code, path
            )
            return emptyList()
        }
        return listOf("$domain$path")
    }

    /**
     * 按模板 protocol 推导 grantTypes/scopes（调用方不可绕过模板自行指定）：
     * - OIDC → authorization_code + refresh_token；openid + profile
     * - HEADER（oauth2-proxy 反代场景，签名 userinfo 需要 email）→ authorization_code；openid + profile + email
     * - LINK/SAML/LDAP_SERVER（占位协议）→ 默认 WEB 集（与 createApplication 的交互型默认一致）
     */
    private fun deriveGrantTypesAndScopes(template: AppTemplateEntity): Pair<List<String>, List<String>> {
        return when (AppProtocol.fromCode(template.protocol)) {
            AppProtocol.OIDC -> OIDC_GRANT_TYPES to OIDC_SCOPES
            AppProtocol.HEADER -> HEADER_GRANT_TYPES to HEADER_SCOPES
            else -> DEFAULT_WEB_GRANT_TYPES to DEFAULT_WEB_SCOPES
        }
    }

    /**
     * 派生 client code（ApplicationCreateReq 要求 ^[a-z0-9-]+$，且 client_id 全局唯一）：
     * 名称 slug 化 + 8 位随机后缀保证唯一；名称无法 slug 化（如纯中文）时回退模板 code。
     *
     * 后缀必须取随机熵（[UuidUtils.randomString]，v4 randomUUID 基）——不能用 uuid v7 前缀：
     * v7 的前 8 个 hex 是 unix 毫秒时间戳的高 32 位，约 65.5s 才翻转一次，同一窗口内的
     * 连续实例化会派生出相同 client_id，撞 authn_applications.client_id 全局唯一约束。
     */
    private fun deriveClientCode(name: String, fallback: String): String {
        val base = slugify(name)
            .ifBlank { slugify(fallback) }
            .ifBlank { "app" }
        return "$base-${UuidUtils.randomString(8)}"
    }

    private fun slugify(value: String): String =
        value.lowercase(Locale.ROOT)
            .replace(Regex("[^a-z0-9]+"), "-")
            .trim('-')
            .take(32)
            .trim('-')

    private fun AppTemplateEntity.toResp(): AppTemplateResp = AppTemplateResp(
        code = code.orEmpty(),
        name = name.orEmpty(),
        category = category.orEmpty(),
        protocol = protocol,
        iconUrl = iconUrl,
        docsUrl = docsUrl,
        configSchema = parseJsonOrNull(configSchema, code),
        defaultPaths = parseJsonOrNull(defaultPaths, code),
        sortOrder = sortOrder,
        enabled = enabled
    )

    /** JSON 文本列 → [JsonNode]；坏 JSON 降级为 null，不让单条脏数据拖垮整个目录列表 */
    private fun parseJsonOrNull(raw: String?, templateCode: String?): JsonNode? {
        if (raw.isNullOrBlank()) return null
        return try {
            jsonMapper.readTree(raw)
        } catch (e: Exception) {
            log.warn("模板 JSON 列解析失败，降级为 null: template={}, error={}", templateCode, e.message)
            null
        }
    }

    // ================================ default_paths 渲染（Task 5 Addendum） ================================
    // 占位渲染实现已提取为同包 internal 的 renderTemplateDefaultPaths（Task 8 Addendum 1），
    // 与 TemplateVerifyService（LINK launchUrl 探测）共用同一份，避免漂移拷贝。

    private companion object {
        private val OIDC_GRANT_TYPES = listOf("authorization_code", "refresh_token")
        private val OIDC_SCOPES = listOf("openid", "profile")
        private val HEADER_GRANT_TYPES = listOf("authorization_code")
        private val HEADER_SCOPES = listOf("openid", "profile", "email")
        private val DEFAULT_WEB_GRANT_TYPES = listOf("authorization_code", "refresh_token")
        private val DEFAULT_WEB_SCOPES = listOf("openid", "profile", "email")
    }
}
