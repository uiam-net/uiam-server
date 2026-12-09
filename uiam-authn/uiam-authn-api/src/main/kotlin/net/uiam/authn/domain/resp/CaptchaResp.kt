package net.uiam.authn.domain.resp

/**
 * 验证码数据
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class CaptchaResp(
    val captchaId: String,
    val image: String,
    val expireIn: Int
)
