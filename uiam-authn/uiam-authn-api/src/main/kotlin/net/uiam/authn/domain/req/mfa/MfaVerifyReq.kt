package net.uiam.authn.domain.req.mfa

/**
 * MFA验证请求DTO
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class MfaVerifyReq(
    /** 用户ID */
    val userId: Long,

    /** 验证码 */
    val code: String
)
