package net.uiam.authn.domain.req.mfa

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * TOTP MFA 激活请求
 *
 * 用户通过 [net.uiam.authn.service.IMfaService.setupTotp] 拿到 secret + qrCodeUrl 后，
 * 在验证器 App 中录入并生成 6 位 code，再用本 DTO 调 activate 端点完成绑定。
 *
 * @property credentialId setup 返回的 pending credential uuid（用于定位待激活凭证）
 * @property code 验证器当前显示的 6 位 TOTP code
 *
 * @author UIAM Team
 */
data class MfaTotpActivateReq(

    @field:NotBlank(message = "credentialId 不能为空")
    val credentialId: String,

    @field:NotBlank(message = "code 不能为空")
    @field:Size(min = 6, max = 6, message = "TOTP code 必须为 6 位")
    val code: String
)
