package net.uiam.core.service.org

/**
 * 成员→组织批量查询端口（依赖倒置：core 定义、dept 实现）
 *
 * 供 core 侧列表端点回填行的组织维度信息（数据权限 DEPT/CUSTOM 档行过滤用），
 * 实现位于 dept-biz（OrgMembershipLookup）。
 *
 * @author UIAM Team
 * @since 2026-11-01
 */
interface IOrgMembershipLookup {

    /**
     * 批量查询成员所属组织 uuid。
     *
     * @param membershipIds 成员 ID 列表（一次分页的当页集合）
     * @param spaceId 空间 ID（null 时不过滤空间）
     * @return membershipId → 组织 uuid 列表（无组织的成员不在 map 中）
     */
    fun findOrgUuidsByMemberships(membershipIds: List<Long>, spaceId: Long?): Map<Long, List<String>>
}
