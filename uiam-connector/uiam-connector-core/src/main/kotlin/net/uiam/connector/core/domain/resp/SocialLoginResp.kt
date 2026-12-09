package net.uiam.connector.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.flow.domain.resp.FlowInstanceResp

/**
 * 社交登录响应
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
data class SocialLoginResp(
    /** UIAM 身份 uuid（会话流程身份回显；资源方以 JWT identity_uuid claim 为准） */
    val userId: String,

    /** 登录 token（P1-3；该用户在此租户无身份时为 null） */
    val token: AuthTokenResp? = null,

    /** 社交 openid（weapp/weoa 通道） */
    val openid: String? = null,

    /** 社交 unionid */
    @field:JsonProperty("union_id")
    val unionId: String? = null,

    /**
     * 认证 flow 会话 continuation（task-14，spec §6.3；可选，null=旧行为）。
     *
     * 请求携带 flow_token 时：登录成功后回填主因子证据，此处挂推进后的 flow 会话
     * （PENDING continuation / COMPLETED / DENIED）。result 恒被剥离。置空契约
     * （修复轮 1 H1/M1）：continuation 为 PENDING/DENIED 时旧字段 `token` 同步置空
     * ——服务端硬强制 MFA 补验/拒绝（页面按"token 空 + flow"切 MFA/拒绝面板，
     * Task 15 消费）；COMPLETED/EXPIRED 保留 token（SDK 兼容：新增键对旧消费端透明）。
     */
    @field:JsonProperty("flow")
    val flow: FlowInstanceResp? = null,
)
