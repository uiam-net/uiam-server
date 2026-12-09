package net.uiam.authn.config

import net.uiam.authn.domain.resp.PasswordValidateResp

/**
 * 空间密码策略配置
 *
 * 从数据库 uiam_spaces 表读取的密码策略配置
 * 每个空间可以有不同的密码策略要求
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class SpacePasswordPolicy(
    /** 密码最小长度 */
    val minLength: Int = 8,

    /** 密码最大长度 */
    val maxLength: Int = 128,

    /** 是否要求大写字母 */
    val requireUppercase: Boolean = true,

    /** 是否要求小写字母 */
    val requireLowercase: Boolean = true,

    /** 是否要求数字 */
    val requireDigit: Boolean = true,

    /** 是否要求特殊字符 */
    val requireSpecial: Boolean = false,

    /** BCrypt 加密强度（4-31） */
    val bcryptStrength: Int = 10,

    /** 密码历史记录数 */
    val historyCount: Int = 5,

    /** 密码过期天数（0 表示永不过期） */
    val expireDays: Int = 0,

    /** 密码过期前提醒天数 */
    val expireReminderDays: Int = 7,

    /** 是否禁止密码包含用户名 */
    val forbidUsername: Boolean = true,

    /** 是否禁止常见弱密码 */
    val forbidCommon: Boolean = true
) {
    companion object {
        /**
         * 系统默认密码策略
         * 当空间没有配置时使用
         */
        fun default() = SpacePasswordPolicy()

        /**
         * 常见弱密码列表
         */
        private val COMMON_PASSWORDS = setOf(
            "password", "123456", "12345678", "qwerty", "abc123",
            "monkey", "1234567", "letmein", "trustno1", "dragon",
            "baseball", "111111", "iloveyou", "master", "sunshine",
            "ashley", "bailey", "shadow", "123123", "password1"
        )
    }

    /**
     * 验证密码是否符合策略
     *
     * @param password 待验证的密码
     * @param username 用户名（用于检查密码是否包含用户名）
     * @return 验证结果
     */
    fun validate(password: String, username: String = ""): PasswordValidateResp {
        val errors = mutableListOf<String>()

        // 1. 检查长度
        if (password.length < minLength) {
            errors.add("密码长度不能少于 $minLength 个字符")
        }
        if (password.length > maxLength) {
            errors.add("密码长度不能超过 $maxLength 个字符")
        }

        // 2. 检查大写字母
        if (requireUppercase && !password.any { it.isUpperCase() }) {
            errors.add("密码必须包含至少一个大写字母")
        }

        // 3. 检查小写字母
        if (requireLowercase && !password.any { it.isLowerCase() }) {
            errors.add("密码必须包含至少一个小写字母")
        }

        // 4. 检查数字
        if (requireDigit && !password.any { it.isDigit() }) {
            errors.add("密码必须包含至少一个数字")
        }

        // 5. 检查特殊字符
        if (requireSpecial && !password.any { !it.isLetterOrDigit() }) {
            errors.add("密码必须包含至少一个特殊字符")
        }

        // 6. 检查是否包含用户名
        if (forbidUsername && username.isNotEmpty() && password.lowercase().contains(username.lowercase())) {
            errors.add("密码不能包含用户名")
        }

        // 7. 检查常见弱密码
        if (forbidCommon && password.lowercase() in COMMON_PASSWORDS) {
            errors.add("密码过于常见，请使用更复杂的密码")
        }

        return if (errors.isEmpty()) {
            PasswordValidateResp.success()
        } else {
            PasswordValidateResp.failure(errors)
        }
    }
}
