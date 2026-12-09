package net.uiam.authn.domain.req.mfa

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size

/**
 * SMS MFA 激活请求
 *
 * 用户通过 [net.uiam.authn.service.IMfaService.sendSmsCode] 拿到短信验证码后，
 * 用本 DTO 调 activate 端点完成绑定。
 *
 * @property phone 手机号（与 send 时一致）
 * @property code 短信收到的验证码
 *
 * @author UIAM Team
 */
data class MfaSmsActivateReq(

    @field:NotBlank(message = "phone 不能为空")
    @field:Pattern(regexp = "^1[3-9]\\d{9}$", message = "phone 必须是合法的国内手机号")
    val phone: String,

    @field:NotBlank(message = "code 不能为空")
    @field:Size(min = 4, max = 8, message = "code 长度必须在 4-8 位之间")
    val code: String
)
