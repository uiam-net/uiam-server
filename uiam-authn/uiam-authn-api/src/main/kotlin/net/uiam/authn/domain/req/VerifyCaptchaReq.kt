package net.uiam.authn.domain.req

import io.swagger.v3.oas.annotations.media.Schema
import jakarta.validation.constraints.NotBlank

/**
 * 验证验证码请求
 *
 * @author UIAM Team
 */
@Schema(description = "验证验证码请求")
data class VerifyCaptchaReq(

    @field:Schema(description = "验证码 ID", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:NotBlank(message = "验证码 ID 不能为空")
    val captchaId: String,

    @field:Schema(description = "用户输入的验证码", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:NotBlank(message = "验证码不能为空")
    val code: String
)
