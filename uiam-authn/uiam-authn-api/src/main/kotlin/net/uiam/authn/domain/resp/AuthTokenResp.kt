package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.authn.flow.domain.resp.FlowInstanceResp

/**
 * Token 响应 DTO
 *
 * @author UIAM Team
 */
data class AuthTokenResp(
    /** Access Token */
    @field:JsonProperty("access_token")
    val accessToken: String,

    /** Token 类型（通常是 Bearer） */
    @field:JsonProperty("token_type")
    val tokenType: String = "Bearer",

    /** 过期时间（秒） */
    @field:JsonProperty("expires_in")
    val expiresIn: Long,

    /** Refresh Token */
    @field:JsonProperty("refresh_token")
    val refreshToken: String? = null,

    /** ID Token (OIDC) */
    @field:JsonProperty("id_token")
    val idToken: String? = null,

    /** 授权范围 */
    @field:JsonProperty("scope")
    val scope: String? = null,

    /**
     * 认证 flow 会话 continuation（task-14，spec §6.3；可选，null=旧行为）。
     *
     * 仅 `POST /v1/authn/bridge/consume` 在请求携带 flow_token 时挂载（REDIRECT
     * 社交登录的 continuation 载体；result 已由签发方剥离）。其余签发路径恒为 null。
     * 置空契约（修复轮 1 H1/M1）：continuation 为 PENDING/DENIED 时同响应的
     * `access_token` 置空串、`refresh_token` 置 null（服务端硬强制 MFA 补验/拒绝，
     * 防 refresh 换新绕过）；COMPLETED/EXPIRED 保留。
     */
    @field:JsonProperty("flow")
    val flow: FlowInstanceResp? = null,
)
