package net.uiam.authn.domain.req

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 刷新验证码请求
 *
 * @author UIAM Team
 */
@Schema(description = "刷新验证码请求")
data class RefreshCaptchaReq(

    @field:Schema(description = "验证码 ID", example = "default", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val captchaId: String = "default"
)
