package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.authn.flow.domain.resp.FlowInstanceResp

/**
 * 扫码确认登录会话响应（spec §6）
 *
 * 状态机：PENDING → CONFIRMED（token 一次性领取后 CONSUMED）/ DENIED。
 *
 * uuid-only：对外契约不含任何雪花 Long id，自标识仅 qrToken（128-bit 随机）；
 * expiresIn 为 TTL 秒计数，非标识符。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
data class QrLoginSessionResp(
    /** 会话令牌（128-bit SecureRandom hex，不可枚举） */
    @JsonProperty("qr_token")
    val qrToken: String,

    /** 二维码内容：{origin}/qr-confirm#t={qrToken} */
    @JsonProperty("qr_content")
    val qrContent: String,

    /** 会话剩余有效期（秒） */
    @JsonProperty("expires_in")
    val expiresIn: Long,

    /** PENDING / CONFIRMED / CONSUMED / DENIED */
    val status: String = "PENDING",

    /** 仅 status=CONFIRMED 的首次领取响应携带；PENDING/DENIED/CONSUMED 恒为 null */
    val token: AuthTokenResp? = null,

    /** 创建会话时声明的目标应用名（可空）；扫码确认页展示用，从会话状态带出 */
    @JsonProperty("app_name")
    val appName: String? = null,

    /**
     * 认证 flow 会话 continuation（task-14，spec §6.3；可选，null=旧行为）。
     *
     * 创建时携带 flow_token 的会话：confirm 通过后服务端反查回填主因子证据，
     * CONFIRMED 轮询响应在此挂推进后的 flow 会话（result 已剥离）。置空契约
     * （修复轮 1 H1/M1）：continuation 为 PENDING/DENIED 时同响应 `token` 恒为
     * null（服务端硬强制，拦截不消费会话）——最终 token 由 flow 补验完成后
     * COMPLETED 响应发放；COMPLETED/EXPIRED 照常一次性领取。
     */
    @JsonProperty("flow")
    val flow: FlowInstanceResp? = null,
)
