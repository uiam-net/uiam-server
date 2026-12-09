package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.Size

/**
 * 扫码确认登录会话创建请求（spec §6）
 *
 * Web 端在生成二维码前调用 POST /v1/authn/qr/sessions。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
data class QrLoginSessionCreateReq(
    /**
     * 绑定租户代码（可选）。
     * 传入则扫码端 token 的租户必须与之一致（不一致拒绝确认）；
     * 不传则 confirm 时采纳扫描端租户。
     */
    @field:Size(max = 64, message = "租户代码长度必须在64位以内")
    @JsonProperty("tenant_code")
    val tenantCode: String? = null,

    /**
     * 发起应用名（可选，展示用，如业务应用）
     */
    @field:Size(max = 128, message = "应用名长度必须在128位以内")
    @JsonProperty("app_name")
    val appName: String? = null,

    /**
     * 认证 flow 会话令牌（task-14，spec §6.3；可选）。
     * 传入则写入 QR 会话存储；移动端 confirm 通过后由服务端反查该会话回填
     * 主因子证据（按策略补 MFA），poll 返回体 flow 字段挂 continuation。
     */
    @field:Size(max = 128, message = "flow_token 长度必须在128位以内")
    @JsonProperty("flow_token")
    val flowToken: String? = null,
)
