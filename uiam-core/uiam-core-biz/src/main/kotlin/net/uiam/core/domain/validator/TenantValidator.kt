package net.uiam.core.domain.validator

import net.uiam.core.domain.entity.TenantEntity
import org.springframework.stereotype.Component
import java.time.OffsetDateTime

/**
 * 租户数据验证器
 *
 * 提供租户创建和更新时的数据验证功能：
 * - 代码格式验证
 * - 名称长度验证
 * - 过期时间验证
 * - 业务规则验证
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
@Component
class TenantValidator(
    private val validationErrors: MutableList<ValidationErrorModel> = mutableListOf()
) {

    data class ValidationErrorModel(
        val field: String,
        val message: String,
        val code: String
    )

    data class ValidationResultModel(
        val isValid: Boolean,
        val errors: List<ValidationErrorModel>
    ) {
        companion object {
            fun success() = ValidationResultModel(true, emptyList())
            fun fail(errors: List<ValidationErrorModel>) = ValidationResultModel(false, errors)
        }
    }

    fun validateForCreate(tenant: TenantEntity): ValidationResultModel {
        validationErrors.clear()

        validateCode(tenant.code)
        validateName(tenant.name)
        validateExpireTime(tenant.expireTime)
        validateStatus(tenant.status)

        return if (validationErrors.isEmpty()) {
            ValidationResultModel.success()
        } else {
            ValidationResultModel.fail(validationErrors.toList())
        }
    }

    fun validateForUpdate(tenant: TenantEntity): ValidationResultModel {
        validationErrors.clear()

        if (!tenant.name.isNullOrBlank()) {
            validateName(tenant.name)
        }

        if (tenant.expireTime != null) {
            validateExpireTime(tenant.expireTime)
        }

        if (tenant.status != 0 && tenant.status != 1) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "status",
                    message = "状态值必须为 0（禁用）或 1（启用）",
                    code = "tenant.status.invalid"
                )
            )
        }

        return if (validationErrors.isEmpty()) {
            ValidationResultModel.success()
        } else {
            ValidationResultModel.fail(validationErrors.toList())
        }
    }

    private fun validateCode(code: String?) {
        if (code.isNullOrBlank()) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "code",
                    message = "租户代码不能为空",
                    code = "tenant.code.required"
                )
            )
            return
        }

        if (code.length < 3 || code.length > 50) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "code",
                    message = "租户代码长度必须在3-50字符之间",
                    code = "tenant.code.invalid_length"
                )
            )
        }

        if (!code.matches(Regex("^[a-zA-Z][a-zA-Z0-9_-]*$"))) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "code",
                    message = "租户代码只能包含字母、数字、下划线、中划线，且必须以字母开头",
                    code = "tenant.code.invalid_format"
                )
            )
        }
    }

    private fun validateName(name: String?) {
        if (name.isNullOrBlank()) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "name",
                    message = "租户名称不能为空",
                    code = "tenant.name.required"
                )
            )
            return
        }

        if (name.length < 2 || name.length > 100) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "name",
                    message = "租户名称长度必须在2-100字符之间",
                    code = "tenant.name.invalid_length"
                )
            )
        }
    }

    private fun validateExpireTime(expireTime: OffsetDateTime?) {
        if (expireTime == null) {
            return
        }

        if (expireTime.isBefore(OffsetDateTime.now())) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "expireTime",
                    message = "过期时间必须晚于当前时间",
                    code = "tenant.expireTime.invalid"
                )
            )
        }
    }

    private fun validateStatus(status: Int) {
        if (status != 0 && status != 1) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "status",
                    message = "状态值必须为 0（禁用）或 1（启用）",
                    code = "tenant.status.invalid"
                )
            )
        }
    }

    fun validateBusinessRules(tenant: TenantEntity, codeExists: Boolean = false): ValidationResultModel {
        validationErrors.clear()

        if (codeExists) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "code",
                    message = "租户代码已存在: ${tenant.code}",
                    code = "tenant.code.duplicate"
                )
            )
        }

        return if (validationErrors.isEmpty()) {
            ValidationResultModel.success()
        } else {
            ValidationResultModel.fail(validationErrors.toList())
        }
    }
}
