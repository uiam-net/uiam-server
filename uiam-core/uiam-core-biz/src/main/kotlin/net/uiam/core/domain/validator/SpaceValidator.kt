package net.uiam.core.domain.validator

import net.uiam.core.domain.entity.SpaceEntity
import org.springframework.stereotype.Component

/**
 * 空间数据验证器
 *
 * 提供空间创建和更新时的数据验证功能：
 * - 代码格式验证
 * - 名称长度验证
 * - 类型验证
 * - 租户和所有者验证
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
@Component
class SpaceValidator(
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

    fun validateForCreate(space: SpaceEntity): ValidationResultModel {
        validationErrors.clear()

        validateTenantId(space.tenantId)
        validateCode(space.code)
        validateName(space.name)
        validateType(space.type)
        validateOwnerId(space.ownerId)

        return if (validationErrors.isEmpty()) {
            ValidationResultModel.success()
        } else {
            ValidationResultModel.fail(validationErrors.toList())
        }
    }

    fun validateForUpdate(space: SpaceEntity): ValidationResultModel {
        validationErrors.clear()

        if (!space.name.isNullOrBlank()) {
            validateName(space.name)
        }

        if (space.type != null) {
            validateType(space.type)
        }

        return if (validationErrors.isEmpty()) {
            ValidationResultModel.success()
        } else {
            ValidationResultModel.fail(validationErrors.toList())
        }
    }

    private fun validateTenantId(tenantId: Long?) {
        if (tenantId == null) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "tenantId",
                    message = "租户ID不能为空",
                    code = "space.tenantId.required"
                )
            )
        }
    }

    private fun validateCode(code: String?) {
        if (code.isNullOrBlank()) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "code",
                    message = "空间代码不能为空",
                    code = "space.code.required"
                )
            )
            return
        }

        if (code.length < 3 || code.length > 50) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "code",
                    message = "空间代码长度必须在3-50字符之间",
                    code = "space.code.invalid_length"
                )
            )
        }

        if (!code.matches(Regex("^[a-zA-Z][a-zA-Z0-9_-]*$"))) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "code",
                    message = "空间代码只能包含字母、数字、下划线、中划线，且必须以字母开头",
                    code = "space.code.invalid_format"
                )
            )
        }
    }

    private fun validateName(name: String?) {
        if (name.isNullOrBlank()) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "name",
                    message = "空间名称不能为空",
                    code = "space.name.required"
                )
            )
            return
        }

        if (name.length < 2 || name.length > 100) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "name",
                    message = "空间名称长度必须在2-100字符之间",
                    code = "space.name.invalid_length"
                )
            )
        }
    }

    private fun validateType(type: String?) {
        if (type.isNullOrBlank()) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "type",
                    message = "空间类型不能为空",
                    code = "space.type.required"
                )
            )
            return
        }

        val validTypes = setOf("project", "department", "team")
        if (type !in validTypes) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "type",
                    message = "空间类型必须是: ${validTypes.joinToString(", ")}",
                    code = "space.type.invalid"
                )
            )
        }
    }

    private fun validateOwnerId(ownerId: Long?) {
        if (ownerId == null) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "ownerId",
                    message = "所有者ID不能为空",
                    code = "space.ownerId.required"
                )
            )
        }
    }

    fun validateBusinessRules(space: SpaceEntity, codeExists: Boolean = false): ValidationResultModel {
        validationErrors.clear()

        if (codeExists) {
            validationErrors.add(
                ValidationErrorModel(
                    field = "code",
                    message = "空间代码已存在: ${space.code}",
                    code = "space.code.duplicate"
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
