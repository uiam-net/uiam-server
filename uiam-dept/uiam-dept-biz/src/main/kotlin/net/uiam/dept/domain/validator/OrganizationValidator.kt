package net.uiam.dept.domain.validator

import net.uiam.dept.domain.entity.OrganizationEntity
import net.uiam.dept.domain.enums.OrganizationTypeEnum

/**
 * 组织数据验证器
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class OrganizationValidator(
    private val existsByCode: (tenantId: Long, code: String, excludeId: Long?) -> Boolean = { _, _, _ -> false },
    private val existsById: (id: Long) -> Boolean = { false }
) {

    companion object {
        /** 代码唯一性冲突（服务层换接 409 resource_already_exists 的判别码） */
        const val ERROR_CODE_DUPLICATE = "org.code.duplicate"

        /** move 引用的父组织不存在（服务层换接 404 organization_not_found 的判别码） */
        const val ERROR_CODE_PARENT_NOT_FOUND = "org.parent.not_found"
    }

    fun validateForCreate(org: OrganizationEntity): ValidationResultModel {
        val errors = mutableListOf<ValidationErrorModel>()

        validateName(org.name, errors)
        validateCode(org.tenantId, org.code, null, errors)
        validateType(org.type, org.parentId, errors)
        validateQuota(org.quotaMaxUsers, org.quotaMaxDepts, errors)

        return if (errors.isEmpty()) ValidationResultModel.success() else ValidationResultModel.fail(errors)
    }

    fun validateForUpdate(org: OrganizationEntity): ValidationResultModel {
        val errors = mutableListOf<ValidationErrorModel>()

        validateName(org.name, errors)
        validateCode(org.tenantId, org.code, org.id, errors)
        validateType(org.type, org.parentId, errors)
        validateQuota(org.quotaMaxUsers, org.quotaMaxDepts, errors)

        return if (errors.isEmpty()) ValidationResultModel.success() else ValidationResultModel.fail(errors)
    }

    fun validateMove(parentId: Long?, childId: Long): ValidationResultModel {
        val errors = mutableListOf<ValidationErrorModel>()

        if (parentId == childId) {
            errors.add(
                ValidationErrorModel(
                    field = "parentId",
                    code = "org.move.to_self",
                    message = "不能将组织移动到自己"
                )
            )
        }

        if (parentId != null && !existsById(parentId)) {
            errors.add(
                ValidationErrorModel(
                    field = "parentId",
                    code = ERROR_CODE_PARENT_NOT_FOUND,
                    message = "父组织不存在: $parentId"
                )
            )
        }

        return if (errors.isEmpty()) ValidationResultModel.success() else ValidationResultModel.fail(errors)
    }

    private fun validateName(name: String?, errors: MutableList<ValidationErrorModel>) {
        when {
            name.isNullOrBlank() -> {
                errors.add(
                    ValidationErrorModel(
                        field = "name",
                        code = "org.name.blank",
                        message = "组织名称不能为空"
                    )
                )
            }

            name.length < 2 || name.length > 100 -> {
                errors.add(
                    ValidationErrorModel(
                        field = "name",
                        code = "org.name.invalid_length",
                        message = "组织名称长度必须在2-100字符之间"
                    )
                )
            }
        }
    }

    private fun validateCode(tenantId: Long?, code: String?, excludeId: Long?, errors: MutableList<ValidationErrorModel>) {
        if (code.isNullOrBlank()) return

        when {
            code.length < 3 || code.length > 50 -> {
                errors.add(
                    ValidationErrorModel(
                        field = "code",
                        code = "org.code.invalid_length",
                        message = "组织代码长度必须在3-50字符之间"
                    )
                )
                return
            }

            !code.matches(Regex("^[a-zA-Z][a-zA-Z0-9_-]*$")) -> {
                errors.add(
                    ValidationErrorModel(
                        field = "code",
                        code = "org.code.invalid_format",
                        message = "组织代码只能包含字母、数字、下划线、中划线，且必须以字母开头"
                    )
                )
                return
            }
        }

        if (tenantId != null && existsByCode(tenantId, code, excludeId)) {
            errors.add(
                ValidationErrorModel(
                    field = "code",
                    code = ERROR_CODE_DUPLICATE,
                    message = "组织代码已存在: $code"
                )
            )
        }
    }

    private fun validateType(type: OrganizationTypeEnum?, parentId: Long?, errors: MutableList<ValidationErrorModel>) {
        if (type == null) {
            errors.add(
                ValidationErrorModel(
                    field = "type",
                    code = "org.type.blank",
                    message = "组织类型不能为空"
                )
            )
            return
        }

        if (type == OrganizationTypeEnum.COMPANY && parentId != null) {
            errors.add(
                ValidationErrorModel(
                    field = "type",
                    code = "org.type.company_has_parent",
                    message = "公司（根节点）不能有父组织"
                )
            )
        }
    }

    private fun validateQuota(maxUsers: Int?, maxDepts: Int?, errors: MutableList<ValidationErrorModel>) {
        if (maxUsers != null && maxUsers < 0) {
            errors.add(
                ValidationErrorModel(
                    field = "quotaMaxUsers",
                    code = "org.quota.invalid",
                    message = "用户配额不能为负数"
                )
            )
        }

        if (maxDepts != null && maxDepts < 0) {
            errors.add(
                ValidationErrorModel(
                    field = "quotaMaxDepts",
                    code = "org.quota.invalid",
                    message = "部门配额不能为负数"
                )
            )
        }
    }
}
