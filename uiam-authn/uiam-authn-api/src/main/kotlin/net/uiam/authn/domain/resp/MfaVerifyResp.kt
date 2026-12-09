package net.uiam.authn.domain.resp

import net.uiam.authn.domain.enums.MfaTypeEnum

/**
 * 验证码发送结果
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class SendCodeResp(
    /** 是否发送成功 */
    val success: Boolean,

    /** 错误消息（如果失败） */
    val errorMessage: String? = null,

    /** 验证码有效期（秒） */
    val expiresIn: Int = 300 // 默认5分钟
) {
    companion object {
        fun success(expiresIn: Int = 300): SendCodeResp {
            return SendCodeResp(success = true, expiresIn = expiresIn)
        }

        fun failure(message: String): SendCodeResp {
            return SendCodeResp(success = false, errorMessage = message)
        }
    }
}

/**
 * MFA验证结果
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class MfaVerifyResp(
    /** 是否验证成功 */
    val success: Boolean,

    /** MFA类型 */
    val mfaType: MfaTypeEnum? = null,

    /** 错误消息（如果失败） */
    val errorMessage: String? = null
) {
    companion object {
        fun success(mfaType: MfaTypeEnum): MfaVerifyResp {
            return MfaVerifyResp(success = true, mfaType = mfaType)
        }

        fun failure(message: String): MfaVerifyResp {
            return MfaVerifyResp(success = false, errorMessage = message)
        }
    }
}
