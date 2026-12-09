package net.uiam.audit.domain.req

/**
 * 用户行为活动基线解读请求（activity-digest P14）
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class UserActivityDigestReq(
    /** 成员 uuid（membership uuid） */
    val userId: String,

    /** 基线窗口天数（缺省 30，服务端钳制 7-90） */
    val baselineDays: Int? = null,

    /** 当前窗口天数（缺省 7，服务端钳制 1-30） */
    val currentDays: Int? = null
)
