package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.authn.flow.domain.resp.FlowInstanceResp

/**
 * WebAuthn 登录响应
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class WebAuthnLoginResp(

    /** 挑战值 */
    val challenge: String,

    /** RP ID */
    @field:JsonProperty("rpId")
    val rpId: String,

    /** 超时时间（毫秒） */
    val timeout: Long,

    /** 是否需要用户验证 */
    @field:JsonProperty("userVerification")
    val userVerification: String? = null,

    /** 允许的凭证列表（Base64URL编码） */
    @field:JsonProperty("allowCredentials")
    val allowCredentials: List<WebAuthnCredentialDescriptorResp>? = null,

    /** 扩展 */
    val extensions: Map<String, Any>? = null,

    /** 用户信息（认证成功后返回） */
    val user: WebAuthnUserResp? = null,

    /** 认证令牌（认证成功后返回） */
    val token: String? = null,

    /** 是否成功 */
    val success: Boolean = false,

    /**
     * 认证 flow 会话 continuation（task-14，spec §6.3；可选，null=旧行为）。
     *
     * 请求携带 flow_token 时：assertion 验证成功后回填主因子证据，此处挂推进后的
     * flow 会话（result 已剥离）。置空契约（修复轮 1 H1/M1）：continuation 为
     * PENDING/DENIED 时旧字段 `token` 同步置 null（服务端硬强制 MFA 补验/拒绝）；
     * COMPLETED/EXPIRED 保留 token。
     */
    @field:JsonProperty("flow")
    val flow: FlowInstanceResp? = null
)
