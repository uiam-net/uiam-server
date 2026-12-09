package net.uiam.authn.validator

import net.uiam.authn.config.SpacePasswordPolicy
import net.uiam.authn.domain.resp.PasswordValidateResp

/**
 * 密码验证器
 *
 * 根据空间密码策略验证用户密码是否符合要求
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
class PasswordValidator(
    private val policy: SpacePasswordPolicy
) {
    /**
     * 验证密码
     *
     * @param password 明文密码
     * @param username 用户名（用于检查密码是否包含用户名）
     * @return 验证结果
     */
    fun validate(password: String, username: String? = null): PasswordValidateResp {
        val errors = mutableListOf<String>()

        // 检查长度
        if (password.length < policy.minLength) {
            errors.add("密码长度不能少于 ${policy.minLength} 位")
        }
        if (password.length > policy.maxLength) {
            errors.add("密码长度不能超过 ${policy.maxLength} 位")
        }

        // 检查大写字母
        if (policy.requireUppercase && !password.any { it.isUpperCase() }) {
            errors.add("密码必须包含至少一个大写字母")
        }

        // 检查小写字母
        if (policy.requireLowercase && !password.any { it.isLowerCase() }) {
            errors.add("密码必须包含至少一个小写字母")
        }

        // 检查数字
        if (policy.requireDigit && !password.any { it.isDigit() }) {
            errors.add("密码必须包含至少一个数字")
        }

        // 检查特殊字符
        if (policy.requireSpecial) {
            val specialChars = "!@#\$%^&*()_+-=[]{}|;:,.<>?"
            if (!password.any { it in specialChars }) {
                errors.add("密码必须包含至少一个特殊字符")
            }
        }

        // 检查是否包含用户名
        if (policy.forbidUsername && !username.isNullOrBlank()) {
            if (password.lowercase().contains(username.lowercase())) {
                errors.add("密码不能包含用户名")
            }
        }

        // 检查常见弱密码
        if (policy.forbidCommon) {
            val commonPasswords = setOf(
                "password", "123456", "12345678", "qwerty", "abc123",
                "monkey", "1234567", "letmein", "trustno1", "dragon",
                "baseball", "111111", "iloveyou", "master", "sunshine",
                "ashley", "bailey", "passw0rd", "shadow", "123123",
                "654321", "superman", "qazwsx", "password1", "admin"
            )
            if (password.lowercase() in commonPasswords) {
                errors.add("密码过于简单，请使用更复杂的密码")
            }
        }

        return if (errors.isEmpty()) {
            PasswordValidateResp.success()
        } else {
            PasswordValidateResp.failure(errors)
        }
    }
}
