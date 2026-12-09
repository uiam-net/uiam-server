package net.uiam.job.job

/**
 * 任务调度类型（job_definitions.kind 列的代码镜像，小写落库）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
enum class JobDefinitionKind(val wireValue: String) {
    /** Quartz cron，分钟级粒度 */
    CRON("cron"),

    /** 毫秒固定间隔 */
    INTERVAL("interval");

    companion object {
        fun fromWire(value: String): JobDefinitionKind? =
            entries.firstOrNull { it.wireValue == value }
    }
}

/**
 * 触发策略（job_definitions.trigger_policy 列的代码镜像，小写落库）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
enum class JobTriggerPolicy(val wireValue: String) {
    /** reconciler 依 cron/interval 注册进 Quartz */
    SCHEDULED("scheduled"),

    /** 不进调度器（next_fire_at 恒空），只经手动触发通道执行 */
    MANUAL_ONLY("manual_only");

    companion object {
        fun fromWire(value: String): JobTriggerPolicy? =
            entries.firstOrNull { it.wireValue == value }
    }
}

/**
 * 日志策略（job_definitions.log_policy 列的代码镜像，小写落库）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
enum class JobLogPolicy(val wireValue: String) {
    /** 每次尝试（含成功）都写执行日志 */
    ALL("all"),

    /** 仅失败记日志（高频任务降噪；手动触发恒记——console 按 request_uuid 轮询依赖它） */
    FAILURES_ONLY("failures_only");

    companion object {
        fun fromWire(value: String): JobLogPolicy? =
            entries.firstOrNull { it.wireValue == value }
    }
}
