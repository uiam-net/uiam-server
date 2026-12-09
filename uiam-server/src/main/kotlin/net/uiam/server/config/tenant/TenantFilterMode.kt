package net.uiam.server.config.tenant

/**
 * 租户过滤校验器的运行模式。
 *
 * 控制jOOQ [TenantScopeVisitListener] 在检测到租户表查询缺失 `tenant_id` 谓词时的行为。
 * 通过 `uiam.tenant.filter.mode` 配置项切换，用于分阶段推进 P0 多租户中心化过滤方案：
 *
 * @see TenantScopeVisitListener
 * @author UIAM Team
 * @since 1.0.0
 */
enum class TenantFilterMode {

    /**
     * **检测 + 日志（默认）**：检测到违规查询时只记 warn 日志，不阻断。
     *
     * 用途：S2 阶段。在 S3 修复所有现存违规调用点之前，先以该模式收集全量违规清单，
     * 评估 false positive 率，避免一上线就 break 所有请求。
     *
     * 日志包含：表名、SQL 摘要、调用栈（简化），便于定位 repository 中的具体方法。
     */
    DETECT_LOG,

    /**
     * **检测 + 抛异常（fail-closed）**：检测到违规查询时抛 [TenantFilterViolationException]，
     * 请求返回 403。
     *
     * 用途：S5 阶段。所有现存违规调用点修复完毕后切换，使系统进入真正的 fail-closed 状态——
     * 任何新写的、绕过 tenant 过滤的查询都会在运行时立刻失败。
     */
    DETECT_THROW,

    /**
     * **完全关闭**：不注册 VisitListener，或 listener 提前返回。
     *
     * 用途：紧急回退开关。仅在排查问题或灰度切换期间的临时使用。
     */
    DISABLED;

    companion object {
        /**
         * 大小写不敏感地从字符串解析模式，未知值回退到 [DETECT_LOG]。
         */
        fun fromString(value: String?): TenantFilterMode = when (value?.trim()?.lowercase()) {
            "detect_throw", "throw", "strict" -> DETECT_THROW
            "disabled", "off", "false" -> DISABLED
            "detect_log", "log", "warn" -> DETECT_LOG
            null, "" -> DETECT_LOG
            else -> DETECT_LOG
        }
    }
}
