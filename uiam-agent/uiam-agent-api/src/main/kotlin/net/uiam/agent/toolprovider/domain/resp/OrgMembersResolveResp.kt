package net.uiam.agent.toolprovider.domain.resp

/**
 * 组织 → 活跃成员解析结果（数据范围展开用）。两组 uuid 串按请求
 * `orgUuids` 顺序聚合去重；只含 `status = ACTIVE` 的成员身份。
 */
data class OrgMembersResolveResp(
    val identityUuids: List<String>,
    val membershipUuids: List<String>
)
