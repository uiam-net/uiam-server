package net.uiam.authz.engine.rbac

import net.uiam.authz.domain.entity.RoleEntity

/**
 * RBAC1 角色继承链展开器（纯函数）
 *
 * 单父树（`authz_roles.parent_role_id`）上溯：给定一组已加载角色，沿父链补全
 * 全部祖先实体（权限继承 = 子角色获得祖先的权限与 scope）。调用方统一经
 * [net.uiam.authz.repository.RoleRepository.findRolesWithAncestors] 使用。
 *
 * 安全属性：
 * - **环安全**：已见集合天然截断（A→B→A 中 B 的父 A 已在集合内，frontier 清空）；
 * - **深度上限**：数据被手工改坏成超深链/病态结构时停止上溯（[MAX_DEPTH]）；
 * - **去重有序**：入参角色在前（持有语义优先），祖先按层序追加，LinkedHashMap 去重。
 *
 * 已知边界（与 SoD 的分工）：SSD/DSD 判定只看持有角色，不沿层级展开——
 * "持有 admin（父是 viewer）"不等于"持有 viewer"，互斥语义以分配/激活集合为准。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
object RoleHierarchyExpander {

    /** 展开深度上限（含入参层）：超过视为病态链，截断并告警由调用方负责 */
    const val MAX_DEPTH = 8

    /**
     * 展开角色集合至含全部存活祖先。
     *
     * @param roles 入参角色（通常为用户持有角色，已过租户裁剪与软删过滤）
     * @param loadByIds 按 id 批量加载（loader 自带软删过滤；已删父自然断链）
     * @return 去重后的完整集合（入参在前 + 祖先按层序）
     */
    fun expand(roles: List<RoleEntity>, loadByIds: (List<Long>) -> List<RoleEntity>): List<RoleEntity> {
        val byId = LinkedHashMap<Long, RoleEntity>()
        roles.forEach { role -> role.id?.let { byId.putIfAbsent(it, role) } }

        var frontier = roles.mapNotNull { it.parentRoleId }.filter { it !in byId }.distinct()
        var depth = 1
        while (frontier.isNotEmpty() && depth < MAX_DEPTH) {
            val parents = loadByIds(frontier)
            parents.forEach { parent -> parent.id?.let { byId.putIfAbsent(it, parent) } }
            frontier = parents
                .mapNotNull { it.parentRoleId }
                .filter { it !in byId }
                .distinct()
            depth++
        }
        return byId.values.toList()
    }
}
