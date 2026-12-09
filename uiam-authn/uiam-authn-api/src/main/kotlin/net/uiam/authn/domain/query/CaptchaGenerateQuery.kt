package net.uiam.authn.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 验证码生成查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "验证码生成查询参数")
data class CaptchaGenerateQuery(
    @field:Schema(description = "验证码ID", example = "default", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val captchaId: String = "default"
)
