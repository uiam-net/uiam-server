package net.uiam.job.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime

/**
 * 任务定义响应（uuid 寻址，雪花 id 不外泄；含 console 体验投影）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobDefinitionResp(
    @field:JsonProperty("uuid")
    val uuid: String,

    @field:JsonProperty("display_name")
    val displayName: String?,

    @field:JsonProperty("description")
    val description: String?,

    @field:JsonProperty("handler_name")
    val handlerName: String,

    @field:JsonProperty("kind")
    val kind: String,

    @field:JsonProperty("cron")
    val cron: String?,

    @field:JsonProperty("interval_ms")
    val intervalMs: Long?,

    @field:JsonProperty("initial_delay_ms")
    val initialDelayMs: Long?,

    @field:JsonProperty("param")
    val param: String?,

    @field:JsonProperty("retry_count")
    val retryCount: Int,

    @field:JsonProperty("retry_interval_ms")
    val retryIntervalMs: Int,

    @field:JsonProperty("trigger_policy")
    val triggerPolicy: String,

    @field:JsonProperty("enabled")
    val enabled: Boolean,

    @field:JsonProperty("log_policy")
    val logPolicy: String,

    @field:JsonProperty("biz_ref")
    val bizRef: Boolean,

    @field:JsonProperty("domain_tag")
    val domainTag: String?,

    /** 下次触发时间（reconciler 回写投影；manual_only/停用/bean 缺席为空） */
    @field:JsonProperty("next_fire_at")
    val nextFireAt: OffsetDateTime?,

    /** 本进程无此 handler bean（部署级裁剪/stale 种子；投影，非正本） */
    @field:JsonProperty("handler_missing")
    val handlerMissing: Boolean,

    /** 最近一次执行摘要投影（无记录为空） */
    @field:JsonProperty("last_begin_at")
    val lastBeginAt: OffsetDateTime?,

    @field:JsonProperty("last_success")
    val lastSuccess: Boolean?,

    @field:JsonProperty("last_result")
    val lastResult: String?,

    /** 'seed'=种子行；console 建的为操作人标识 */
    @field:JsonProperty("created_by")
    val createdBy: String?,

    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime?,

    @field:JsonProperty("updated_at")
    val updatedAt: OffsetDateTime?,
)

/**
 * 执行历史响应（手动与定时同源同表，trigger_source 区分）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobExecutionLogResp(
    @field:JsonProperty("uuid")
    val uuid: String,

    @field:JsonProperty("handler_name")
    val handlerName: String,

    @field:JsonProperty("handler_param")
    val handlerParam: String?,

    /** 第几次尝试（1 起，refire 重试递增） */
    @field:JsonProperty("execute_index")
    val executeIndex: Int,

    @field:JsonProperty("begin_at")
    val beginAt: OffsetDateTime,

    /** 空 = 在途 */
    @field:JsonProperty("end_at")
    val endAt: OffsetDateTime?,

    @field:JsonProperty("duration_ms")
    val durationMs: Long?,

    @field:JsonProperty("success")
    val success: Boolean,

    @field:JsonProperty("result")
    val result: String?,

    /** scheduled | manual */
    @field:JsonProperty("trigger_source")
    val triggerSource: String,

    @field:JsonProperty("triggered_by")
    val triggeredBy: String?,

    /** 手动触发请求回链（console 按 request_uuid 精确轮询） */
    @field:JsonProperty("request_uuid")
    val requestUuid: String?,

    @field:JsonProperty("biz_ref")
    val bizRef: String?,

    @field:JsonProperty("instance_uuid")
    val instanceUuid: String?,
)

/**
 * 任务实例响应（雪花租户键不对外——平台视图由查询参数服务端过滤）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobInstanceResp(
    @field:JsonProperty("uuid")
    val uuid: String,

    @field:JsonProperty("kind")
    val kind: String,

    @field:JsonProperty("handler_name")
    val handlerName: String?,

    @field:JsonProperty("definition_uuid")
    val definitionUuid: String?,

    /** pending | running | paused | succeeded | failed | canceled */
    @field:JsonProperty("status")
    val status: String,

    /** 域词汇状态（console 副列） */
    @field:JsonProperty("domain_status")
    val domainStatus: String?,

    @field:JsonProperty("progress")
    val progress: Int?,

    @field:JsonProperty("message")
    val message: String?,

    @field:JsonProperty("idem_key")
    val idemKey: String?,

    @field:JsonProperty("biz_ref")
    val bizRef: String?,

    /** manual | scheduled | api | external */
    @field:JsonProperty("trigger_source")
    val triggerSource: String?,

    @field:JsonProperty("created_by")
    val createdBy: String?,

    @field:JsonProperty("begin_at")
    val beginAt: OffsetDateTime?,

    @field:JsonProperty("end_at")
    val endAt: OffsetDateTime?,

    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime?,

    @field:JsonProperty("updated_at")
    val updatedAt: OffsetDateTime?,
)

/**
 * 手动触发受理回执（202 + request_uuid 轮询模型）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobTriggerResp(
    @field:JsonProperty("request_uuid")
    val requestUuid: String,
)

/**
 * 域受信通道触发回执（受理时实例尚未产生，instance_uuid 恒 null，预留给域薄端点）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobDispatchResp(
    @field:JsonProperty("request_uuid")
    val requestUuid: String,

    @field:JsonProperty("instance_uuid")
    val instanceUuid: String?,
)

/**
 * 执行器目录项（console 新建/触发下拉数据源；本进程 getBeansOfType(JobHandler)）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobHandlerCatalogItemResp(
    @field:JsonProperty("bean_name")
    val beanName: String,

    @field:JsonProperty("simple_class_name")
    val simpleClassName: String,

    @field:JsonProperty("display_name")
    val displayName: String?,
)

/**
 * 执行器目录（对象内嵌列表——R2 §六：HTTP 边界不存在裸数组）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobHandlerCatalogResp(
    @field:JsonProperty("handlers")
    val handlers: List<JobHandlerCatalogItemResp>,
)
