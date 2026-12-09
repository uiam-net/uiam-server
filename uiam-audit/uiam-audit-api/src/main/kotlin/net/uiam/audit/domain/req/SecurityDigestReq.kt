package net.uiam.audit.domain.req

/**
 * 安全摘要生成请求（security-digest P5）
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class SecurityDigestReq(
    /** 统计窗口天数（缺省 7，服务端钳制 1-90） */
    val days: Int? = null
)
