package net.uiam.job.domain.req

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size

/**
 * 创建任务定义请求（console 面）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobDefinitionCreateReq(
    @field:NotBlank
    @field:Size(max = 128)
    val display_name: String? = null,

    @field:Size(max = 512)
    val description: String? = null,

    @field:NotBlank
    @field:Size(max = 128)
    val handler_name: String? = null,

    @field:NotBlank
    @field:Pattern(regexp = "cron|interval", message = "kind 只接受 cron | interval")
    val kind: String? = null,

    /** kind=cron 必填（服务端恒等校验 + 归一化粗检） */
    @field:Size(max = 64)
    val cron: String? = null,

    /** kind=interval 必填（正整数毫秒） */
    val interval_ms: Long? = null,

    val initial_delay_ms: Long? = null,

    @field:Size(max = 512)
    val param: String? = null,

    val retry_count: Int? = 0,

    val retry_interval_ms: Int? = 1000,

    @field:Pattern(regexp = "scheduled|manual_only", message = "trigger_policy 只接受 scheduled | manual_only")
    val trigger_policy: String? = "scheduled",

    @field:Pattern(regexp = "all|failures_only", message = "log_policy 只接受 all | failures_only")
    val log_policy: String? = "all",

    @field:Size(max = 32)
    val domain_tag: String? = null,

    val biz_ref: Boolean? = false,
)

/**
 * 更新任务定义请求（PATCH 语义：null = 不改；handler_name/kind/trigger_policy 身份字段不可改）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobDefinitionUpdateReq(
    @field:Size(max = 128)
    val display_name: String? = null,

    @field:Size(max = 512)
    val description: String? = null,

    /** 仅 kind=cron 定义可改；非法 cron → 400 */
    @field:Size(max = 64)
    val cron: String? = null,

    /** 仅 kind=interval 定义可改 */
    val interval_ms: Long? = null,

    val initial_delay_ms: Long? = null,

    @field:Size(max = 512)
    val param: String? = null,

    val retry_count: Int? = null,

    val retry_interval_ms: Int? = null,

    /** 运行级启停 */
    val enabled: Boolean? = null,

    @field:Pattern(regexp = "all|failures_only", message = "log_policy 只接受 all | failures_only")
    val log_policy: String? = null,

    @field:Size(max = 32)
    val domain_tag: String? = null,

    val biz_ref: Boolean? = null,
)

/**
 * 手动触发请求。
 *
 * 与基线的差异（设计记录）：uiam 任务全部平台级、无跨租户定向执行风险，
 * 且存在 device 清理等需要传参的场景，故通用面允许 param_override
 * （空白串视同无覆盖，用定义默认 param）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobTriggerReq(
    /** 参数覆盖（空 = 用定义默认 param） */
    @field:Size(max = 512)
    val param_override: String? = null,
)

/**
 * 创建任务实例请求（域 API 受信通道；通用 REST 面不开实例创建）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobInstanceCreateReq(
    @field:NotBlank
    @field:Size(max = 64)
    val kind: String? = null,

    @field:Size(max = 128)
    val handler_name: String? = null,

    @field:Size(max = 36)
    val definition_uuid: String? = null,

    @field:Size(max = 128)
    val idem_key: String? = null,

    @field:Size(max = 128)
    val biz_ref: String? = null,

    @field:Size(max = 16)
    val trigger_source: String? = null,

    /** 域业务初始状态词汇（status 落 pending 规范态） */
    @field:Size(max = 32)
    val domain_status: String? = null,

    /** 租户 uuid（平台级实例省略） */
    @field:Size(max = 36)
    val tenant_uuid: String? = null,
)

/**
 * 实例执行进度上报（域执行器回写；PATCH 语义）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class InstanceExecutionUpdate(
    /** 规范状态（running/paused/succeeded/failed/canceled；终态行再改 → 400） */
    @field:NotBlank
    @field:Size(max = 16)
    val status: String? = null,

    @field:Size(max = 32)
    val domain_status: String? = null,

    /** 0-100 */
    val progress: Int? = null,

    @field:Size(max = 512)
    val message: String? = null,
)
