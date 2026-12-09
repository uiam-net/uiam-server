package net.uiam.authz.domain.entity

import net.uiam.authz.domain.enums.RoleConflictTypeEnum
import java.time.LocalDateTime
import java.io.Serializable

/**
 * 角色互斥约束实体（RBAC2 SoD）
 *
 * 一行 = 一个无序角色对的互斥定义。应用层保证 [roleAId] < [roleBId]（规范序），
 * 使 uk_role_conflicts_pair 唯一约束对无序对生效。
 *
 * 本表删除为硬删——约束定义是配置而非留痕记录（审计走 @Audited 事件），
 * 且软删行会永久占用唯一对（管理员无法重建）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class RoleConflictEntity(
    var id: Long? = null,
    var uuid: String? = null,
    /** 租户ID（0=系统级全局约束，对所有租户生效） */
    var tenantId: Long? = null,
    /** 角色 A 内部ID（规范序较小） */
    var roleIdA: Long? = null,
    /** 角色 B 内部ID（规范序较大） */
    var roleIdB: Long? = null,
    /** 约束类型存储码：ssd / dsd */
    var conflictType: String = RoleConflictTypeEnum.SSD.code,
    /** 约束说明（SoD 业务理由） */
    var description: String? = null,
    /** 是否启用 */
    var enabled: Boolean = true,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var createdAt: LocalDateTime? = null,
    var updatedAt: LocalDateTime? = null,
) : Serializable {

    /** 类型枚举视图 */
    fun typeEnum(): RoleConflictTypeEnum? = RoleConflictTypeEnum.fromCode(conflictType)

    /** 判断 [roleId] 是否属于本约束对 */
    fun involves(roleId: Long): Boolean = roleIdA == roleId || roleIdB == roleId

    /** 给定对端角色 id，返回另一端（不在对内返回 null） */
    fun counterpartOf(roleId: Long): Long? = when (roleId) {
        roleIdA -> roleIdB
        roleIdB -> roleIdA
        else -> null
    }
}
