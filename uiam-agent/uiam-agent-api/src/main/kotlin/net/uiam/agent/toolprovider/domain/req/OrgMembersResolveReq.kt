package net.uiam.agent.toolprovider.domain.req

/**
 * 组织 → 活跃成员解析请求（数据范围展开用）。`orgUuids` 为组织 uuid 串列表，
 * 数量上下限（1..200）由服务层校验。
 */
data class OrgMembersResolveReq(
    val orgUuids: List<String>
)
