package net.uiam.core.service.authz

/**
 * 角色 uuid ↔ 内部雪花 id 解析服务
 *
 * 扩展属性角色权限覆盖行（core 模块）以内部 roleId 存储，
 * 对外契约 uuid 寻址；本接口提供双向翻译。
 * 由 uiam-authz-biz 提供具体实现（RoleRepository 桥接），
 * 解耦 core 对 authz 的直接依赖（同 [IUserRoleQueryService] 先例）。
 *
 * 实现约定：
 * - 查询按 tenantId 显式过滤（角色为租户级资源，无 space 维度）；
 * - 未删除角色才可见（DELETED_AT IS NULL）；
 * - 查不到返回 null / 空映射，由调用方决定 fail-closed 语义。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
interface IRoleUuidResolver {

    /**
     * roleUuid → roleId（租户内未删除角色）
     *
     * @param tenantId 租户 ID
     * @param roleUuid 角色 uuid
     * @return 角色 id，角色不存在 / 不属于该租户 / 已删除时返回 null
     */
    fun findRoleIdByUuid(tenantId: Long, roleUuid: String): Long?

    /**
     * roleId 批量反查 roleUuid（租户内未删除角色）
     *
     * @param tenantId 租户 ID
     * @param roleIds 角色 id 集合
     * @return roleId → roleUuid 映射；查不到的 id 不出现在结果中
     */
    fun findRoleUuidsByRoleIds(tenantId: Long, roleIds: Collection<Long>): Map<Long, String>
}
