package net.uiam.dept.domain.req

/**
 * 合并组织请求
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class MergeReq(
    /**
     * 目标组织 uuid（保留）
     */
    val targetId: String,

    /**
     * 源组织 uuid（将被删除）
     */
    val sourceId: String
)
