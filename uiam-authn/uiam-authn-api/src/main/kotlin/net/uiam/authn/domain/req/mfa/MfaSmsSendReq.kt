package net.uiam.authn.domain.req.mfa

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern

/**
 * SMS MFA 发送验证码请求
 *
 * @property phone 接收验证码的手机号
 *
 * @author UIAM Team
 */
data class MfaSmsSendReq(

    @field:NotBlank(message = "phone 不能为空")
    @field:Pattern(regexp = "^1[3-9]\\d{9}$", message = "phone 必须是合法的国内手机号")
    val phone: String
)
