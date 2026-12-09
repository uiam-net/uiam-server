package net.uiam.authn.domain.resp

/**
 * 密码验证响应
 *
 * @author UIAM Team
 */
data class PasswordValidateResp(
    /** 是否验证通过 */
    val valid: Boolean,

    /** 错误信息列表 */
    val errors: List<String> = emptyList()
) {
    companion object {
        /**
         * 创建成功的验证响应
         */
        fun success() = PasswordValidateResp(valid = true)

        /**
         * 创建失败的验证响应
         */
        fun failure(error: String) = PasswordValidateResp(
            valid = false,
            errors = listOf(error)
        )

        /**
         * 创建失败的验证响应（多个错误）
         */
        fun failure(errors: List<String>) = PasswordValidateResp(
            valid = false,
            errors = errors
        )
    }
}
