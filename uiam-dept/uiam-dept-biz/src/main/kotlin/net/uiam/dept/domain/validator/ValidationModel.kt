package net.uiam.dept.domain.validator

/**
 * 验证错误模型
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class ValidationErrorModel(
    /**
     * 字段名
     */
    val field: String,

    /**
     * 错误码
     */
    val code: String,

    /**
     * 错误消息
     */
    val message: String
)

/**
 * 验证结果模型
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class ValidationResultModel(
    /**
     * 是否验证通过
     */
    val isValid: Boolean,

    /**
     * 错误列表
     */
    val errors: List<ValidationErrorModel> = emptyList()
) {
    companion object {
        fun success(): ValidationResultModel {
            return ValidationResultModel(isValid = true, errors = emptyList())
        }

        fun fail(errors: List<ValidationErrorModel>): ValidationResultModel {
            return ValidationResultModel(isValid = false, errors = errors)
        }
    }

    fun getErrorMessage(): String {
        return errors.joinToString("; ") { "${it.field}: ${it.message}" }
    }
}
