package net.uiam.protocol.oidc.config

import org.springframework.boot.context.properties.ConfigurationProperties

/**
 * OAuth2 配置属性
 *
 * @author UIAM Team
 */
@ConfigurationProperties(prefix = "uiam.oauth2")
data class OAuth2Properties(
    /**
     * Issuer URL
     */
    var issuerUrl: String = "http://localhost:8081",

    /**
     * Token 存储类型：jdbc 或 redis
     */
    var tokenStorageType: String = "jdbc",

    /**
     * JWK 配置
     */
    var jwk: JwkProperties = JwkProperties(),

    /** 委托类客户端（grant 含 token-exchange）access token TTL 上限（秒），spec §7 #7。 */
    var delegationMaxTtlSeconds: Long = 900,

    /** 全局强制授权码流 PKCE（含机密客户端）；默认 false 保持兼容，spec §7 #5。 */
    var forcePkceAuthCode: Boolean = false,

    /** RFC 7591 动态客户端注册（S091） */
    var dcr: DcrProperties = DcrProperties(),

    /**
     * Batch 2D：受保护外部资源登记表（RFC 8707 + RFC 9728，支撑 Agent-as-a-Tool / 外部 MCP Server）。
     *
     * 为空时维持兼容开放模式（任意合法 URI 透传为 aud）；非空时强制校验 `resource` 必须已登记、
     * 调用方 `client_trust_level` 在白名单内，且最终签发 `scope` 裁剪至该资源的 `allowedScopes` 子集。
     */
    var protectedResources: List<ProtectedResourceProperties> = emptyList()
)

/**
 * 单个受保护外部资源登记项（如 `https://mcp.example.com`）。
 */
data class ProtectedResourceProperties(
    /** 资源规范 URI（RFC 8707 resource / JWT aud）。 */
    var resource: String = "",
    /** 可选展示名。 */
    var displayName: String? = null,
    /** 允许签发给此资源的 scope 白名单（为空表示不按资源收紧 scope）。 */
    var allowedScopes: List<String> = emptyList(),
    /** 允许访问此资源的客户端信任等级白名单（为空表示不限制；如 FIRST_PARTY_WEB / EXTERNAL_MCP_CLIENT / UNTRUSTED_DCR）。 */
    var allowedClientTrustLevels: List<String> = emptyList(),
    /** 是否要求 DPoP 证明绑定（可选强化项）。 */
    var requireDpop: Boolean = false
)

/**
 * RFC 7591 动态客户端注册配置（S091）
 *
 * 信任模型双轨：
 * - IAT 门槛注册（RFC 7591 §3.3）恒可用：管理端签发 `rt-` 注册令牌，注册请求携带；
 * - 受限开放注册：默认关；面向 Codex 等终端 CLI（rmcp 的 DCR 请求不带任何凭证），
 *   开启后强制公共客户端（none + 授权码 grants + PKCE），scope 收紧到白名单，
 *   目标租户由 open-registration-tenant-code 指定（匿名请求无租户上下文，只能按部署绑定）。
 */
data class DcrProperties(
    /** 开放注册开关（默认关） */
    var openRegistrationEnabled: Boolean = false,

    /** 开放注册产出应用的归属租户 code（开启时必配） */
    var openRegistrationTenantCode: String? = null,

    /** 开放注册允许的 scope 白名单 */
    var openRegistrationAllowedScopes: List<String> = listOf("openid", "profile", "email", "offline_access"),

    /** 注册端点每分钟每 IP 请求上限（<=0 关闭限流，不建议） */
    var rateLimitPerMinute: Long = 30
)
