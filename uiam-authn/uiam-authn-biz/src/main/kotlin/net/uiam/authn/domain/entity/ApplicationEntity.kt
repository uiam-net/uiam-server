package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * 应用实体 (OAuth2/OIDC 客户端)
 *
 * @author UIAM Team
 */
data class ApplicationEntity(
    var id: Long? = null,

    var uuid: String? = null,

    var tenantId: Long? = null,

    /** 客户端 ID (OAuth2/OIDC client_id) */
    var clientId: String? = null,

    /** 应用名称 */
    var name: String? = null,

    /** 客户端名称（显示用） */
    var clientName: String? = null,

    /** 客户端密钥 (deprecated, 使用 application_secrets 表) */
    var secret: String? = null,

    /** 描述 */
    var description: String? = null,

    /** 应用类型: Native, SPA, Traditional, MachineToMachine, Protected, SAML */
    var type: String? = null,

    /** OIDC 客户端元数据 (jsonb) */
    var oidcClientMetadata: String? = null,

    /** 自定义客户端元数据 (jsonb) */
    var customClientMetadata: String? = null,

    /** Protected App 元数据 (jsonb) */
    var protectedAppMetadata: String? = null,

    /** 自定义数据 (jsonb) */
    var customData: String? = null,

    /** 是否第三方应用 */
    var isThirdParty: Boolean = false,

    var createdAt: OffsetDateTime? = null,

    var updatedAt: OffsetDateTime? = null,

    // ========== S2S 相关字段 ==========
    /** 是否启用 S2S 认证 */
    var isS2sEnabled: Boolean = false,

    /** 认证方式：client_secret_basic, client_secret_post, private_key_jwt, tls_client_auth, none（公共客户端） */
    var authenticationMethod: String? = "client_secret_basic",

    /** RFC7591：注册来源（admin/dynamic/dynamic-open；存量默认 admin） */
    var registrationSource: String = "admin",

    /** RFC7591：签发本动态客户端的注册令牌 uuid（可空=非动态注册） */
    var registrationTokenUuid: String? = null,

    /** 是否强制 PKCE（公共客户端/none 认证必须为 true，integration-scenarios 093） */
    var requireProofKey: Boolean = false,

    /** 授权码流程是否需要用户 consent 确认 */
    var requireConsent: Boolean = false,

    /** refresh token 是否复用（false=轮换，旧 token 一次性；integration-scenarios 005） */
    var reuseRefreshTokens: Boolean = false,

    /** 重定向 URI 列表 (JSON 数组字符串，正式列而非寄居 metadata) */
    var redirectUris: String? = null,

    /** 登出回跳白名单（JSON 数组，006 end_session） */
    var postLogoutRedirectUris: String? = null,

    /** Private Key JWT 的 JWK Set (JSON) */
    var jwkSet: String? = null,

    /** 允许的 scopes (JSON 数组) */
    var allowedScopes: String? = null,

    /** 最大权限级别：system_admin, tenant_admin, tenant_user */
    var maxPermissionLevel: String? = null,

    /** 允许的授权类型 (JSON 数组) */
    var allowedGrantTypes: String? = null,

    /** 客户端证书指纹 (SHA-256，用于 mTLS) */
    var clientCertFingerprint: String? = null,

    /** Access Token 有效期（秒） */
    var accessTokenValidity: Int = 3600,

    /** Refresh Token 有效期（秒） */
    var refreshTokenValidity: Int = 2592000,

    /** 供应商 ID (用于 S2S 供应商应用) */
    var supplierId: Long? = null,

    /** 状态：1=正常, 0=禁用, -1=锁定 */
    var status: Int = 1,

    /** 删除时间（软删除） */
    var deletedAt: OffsetDateTime? = null,

    // ========== 品牌与标签（integration-scenarios 028） ==========
    /** 应用 Logo URL */
    var logoUrl: String? = null,

    /** 应用主页 URL */
    var homeUrl: String? = null,

    /** 隐私政策 URL */
    var privacyUrl: String? = null,

    /** 服务条款 URL */
    var termsUrl: String? = null,

    /** 应用标签 (JSON 数组字符串，如 ["ai-integration"]) */
    var tags: String? = null,

    // ========== 托管登录上下文（human-oidc-login） ==========
    /** 托管登录页社交/passkey 入口使用的默认空间 code（可空；Task 6 托管页消费） */
    var defaultSpaceCode: String? = null,

    /** 是否跨租户应用（允许任意租户用户通过 Portal/OIDC 登录） */
    var isCrossTenant: Boolean = false,

    /** 扫码确认登录自定义深链模板（可空，含 {qrToken} 占位） */
    var qrConfirmDeepLink: String? = null,

    // ========== 应用协议与模板（app-protocol-adapter P1） ==========
    /** 认证协议（应用侧词表 AppProtocol：OIDC/SAML/HEADER/LINK/LDAP_SERVER，存量应用默认 OIDC） */
    var protocol: String = "OIDC",

    /** 创建时选用的应用模板 code（app_templates.code，可空=未用模板） */
    var templateCode: String? = null
)

/**
 * 应用类型枚举
 */
enum class ApplicationTypeEnum(val value: String) {
    NATIVE("Native"),
    SPA("SPA"),
    TRADITIONAL("Traditional"),
    MACHINE_TO_MACHINE("MachineToMachine"),
    PROTECTED("Protected"),
    SAML("SAML")
}

/**
 * 应用类型对外词表（integration-scenarios 028）：创建/更新请求与 Resp 统一使用
 * WEB/SPA/NATIVE/SERVICE；DB 存内部值（Traditional/SPA/Native/MachineToMachine）。
 *
 * @author UIAM Team
 */
object ApplicationTypeVocabulary {
    private val externalToInternal = mapOf(
        "WEB" to "Traditional",
        "SPA" to "SPA",
        "NATIVE" to "Native",
        "SERVICE" to "MachineToMachine"
    )
    private val internalToExternal = externalToInternal.entries.associate { (k, v) -> v to k }

    /** 对外语表 → DB 内部值；未知值原样返回（容错历史数据） */
    fun toInternal(external: String): String = externalToInternal[external.uppercase()] ?: external

    /** DB 内部值 → 对外语表；未知值原样返回（Protected/SAML 等历史类型） */
    fun toExternal(internal: String?): String? = internal?.let { internalToExternal[it] ?: it }
}
