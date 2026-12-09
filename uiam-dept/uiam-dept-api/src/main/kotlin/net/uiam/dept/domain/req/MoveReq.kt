package net.uiam.dept.domain.req

/**
 * 移动组织请求
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class MoveReq(
    /**
     * 目标父组织 uuid（null表示移动到根）
     */
    val targetParentId: String?,

    /**
     * 要移动的组织 uuid（与路径 childId 一致时以路径为准）
     */
    val orgId: String
)
