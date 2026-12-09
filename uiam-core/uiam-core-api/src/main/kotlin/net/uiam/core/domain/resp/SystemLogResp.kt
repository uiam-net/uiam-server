package net.uiam.core.domain.resp

/**
 * 系统日志响应
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
data class SystemLogResp(
    /**
     * 时间戳
     */
    val timestamp: String,

    /**
     * 日志级别
     */
    val level: String,

    /**
     * Logger 名称
     */
    val logger: String,

    /**
     * 日志消息
     */
    val message: String,

    /**
     * 线程名
     */
    val thread: String? = null,

    /**
     * 异常信息
     */
    val exception: String? = null,

    /**
     * MDC 其他属性
     */
    val mdc: Map<String, String>? = null
)
