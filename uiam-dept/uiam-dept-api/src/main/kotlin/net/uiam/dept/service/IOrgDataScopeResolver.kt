package net.uiam.dept.service

/**
 * 组织数据范围解析器（authz 数据权限 DEPT 档位的组织侧端口）
 *
 * authz 模块（数据权限计算）依赖本接口，实现位于 dept-biz；
 * 借端口隔离 authz-biz → dept-biz 的模块依赖方向（gradle 上 authz 仅依赖 dept-api）。
 *
 * @author UIAM Team
 * @since 2026-11-01
 */
interface IOrgDataScopeResolver {

    /**
     * 查询成员的主组织 uuid（按主组织标记，无主组织时回退任一所属组织）。
     *
     * @param membershipId 成员 ID
     * @param spaceId 空间 ID（组织成员关系按空间隔离；null 时不过滤空间）
     * @return 主组织 uuid；成员不属于任何组织时返回 null
     */
    fun findPrimaryOrgUuid(membershipId: Long, spaceId: Long?): String?

    /**
     * 展开组织的子树 uuid 集合（含自身；基于物化路径前缀匹配）。
     *
     * @param orgUuid 组织 uuid
     * @return 组织自身 + 全部后代的 uuid 集；组织不存在时返回空集
     */
    fun expandSubtreeUuids(orgUuid: String): Set<String>
}
