package net.uiam.authz.domain.entity

import net.uiam.authz.domain.enums.DataScopeEnum
import java.time.OffsetDateTime

/**
 * 角色数据权限规则实体（authz_role_data_permissions，逐列对齐表结构）
 *
 * 存储语义（首批落地约定，见 docs/data/README.md）：
 * - [resourceType] = [RESOURCE_TYPE_ALL]（"*"）通用档——数据范围对角色持有的全部资源生效，首期不按资源分档；
 * - [scopeType] 存 [DataScopeEnum.name]（"ALL"/"DEPT_AND_SUB"/"DEPT_ONLY"/"SELF"/"CUSTOM"）；
 * - [scopeValue] 仅 CUSTOM 使用：JSON 数组字符串，元素为组织 uuid（TEXT 列，MySQL/PG 双库安全）。
 *
 * @author UIAM Team
 * @since 2026-11-01
 */
data class RoleDataPermissionEntity(
    var id: Long? = null,

    var uuid: String? = null,

    var tenantId: Long? = null,

    var roleId: Long? = null,

    /** 资源类型（"*"=通用档） */
    var resourceType: String? = null,

    /** 数据范围（DataScopeEnum.name） */
    var scopeType: String? = null,

    /** 范围值（CUSTOM 时为组织 uuid JSON 数组） */
    var scopeValue: String? = null,

    var createdBy: Long? = null,

    var updatedBy: Long? = null,

    var deletedBy: Long? = null,

    /** 删除时间 */
    var deletedAt: OffsetDateTime? = null,

    var createdAt: OffsetDateTime? = null,

    var updatedAt: OffsetDateTime? = null
) {
    companion object {
        /** 通用档资源类型：数据范围不按资源区分 */
        const val RESOURCE_TYPE_ALL = "*"
    }

    /** 解析数据范围枚举（null 安全：脏数据返回 null 由调用方兜底） */
    fun toScopeEnum(): DataScopeEnum? = DataScopeEnum.fromString(scopeType)

    fun isDeleted(): Boolean = deletedAt != null
}
