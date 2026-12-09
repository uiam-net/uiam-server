package net.uiam.job.job

/**
 * 任务定义种子（各业务域在自己的 biz 模块里声明，无中央种子文件）。
 *
 * 语义（对齐任务中心 D1/D2）：
 * - 种子值 = 现运行时配置默认值解析后的终值，改代码默认值只影响新装库；
 * - JobSeeder 启动时 insert-if-absent 导入 job_definitions，**绝不 UPDATE**
 *   （console 手改永远赢）；
 * - 同 handlerName 双域重复声明 → 启动 fail-fast。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobDefinitionSeed(
    /** 执行器 bean 名（全局唯一，对账正本键 = Quartz JobKey） */
    val handlerName: String,
    /** console 展示名 */
    val displayName: String,
    /** 任务说明 */
    val description: String? = null,
    /** 调度类型（CRON 时 cron 必填；INTERVAL 时 intervalMs 必填） */
    val kind: JobDefinitionKind = JobDefinitionKind.CRON,
    /** Quartz cron（kind=CRON 必填，入库前归一化） */
    val cron: String? = null,
    /** 固定间隔毫秒（kind=INTERVAL 必填） */
    val intervalMs: Long? = null,
    /** interval 型首发延迟毫秒（默认 0） */
    val initialDelayMs: Long? = null,
    /** 默认执行参数（原样透传 handler；bizRef=true 时即业务键原值） */
    val param: String? = null,
    /** 失败重试次数 */
    val retryCount: Int = 0,
    /** 重试间隔毫秒 */
    val retryIntervalMs: Int = 1000,
    /** 触发策略（SCHEDULED=进调度器；MANUAL_ONLY=仅手动触发） */
    val triggerPolicy: JobTriggerPolicy = JobTriggerPolicy.SCHEDULED,
    /** 日志策略（ALL=每次执行都记；FAILURES_ONLY=仅失败记） */
    val logPolicy: JobLogPolicy = JobLogPolicy.ALL,
    /** 域标签（console 分组过滤用，如 tenant/authn/security） */
    val domainTag: String? = null,
    /** param 是否即业务键（true 时执行日志 biz_ref 列盖章 param 原值） */
    val bizRef: Boolean = false,
)
