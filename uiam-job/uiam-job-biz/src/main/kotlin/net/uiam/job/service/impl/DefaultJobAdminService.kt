package net.uiam.job.service.impl

import org.jooq.Condition
import org.jooq.impl.DSL
import org.springframework.stereotype.Service
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.job.domain.req.JobDefinitionCreateReq
import net.uiam.job.domain.req.JobDefinitionUpdateReq
import net.uiam.job.domain.resp.JobDefinitionResp
import net.uiam.job.job.JobDefinitionKind
import net.uiam.job.repository.JobDefinitionRepository
import net.uiam.job.repository.JobExecutionLogRepository
import net.uiam.job.search.JobDefinitionRsqlFilterAdapter
import net.uiam.job.service.JobHandlerCatalogService
import net.uiam.job.service.IJobAdminService
import net.uiam.job.support.JobCronValidator
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 任务定义管理服务（console 面）。
 *
 * 正本变更（cron/param/启停）经 reconciler 秒级收敛进 Quartz，本服务不碰调度器。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Service
open class DefaultJobAdminService(
    private val definitionRepository: JobDefinitionRepository,
    private val executionLogRepository: JobExecutionLogRepository,
    private val catalogService: JobHandlerCatalogService,
) : IJobAdminService {

    override fun pageByFilter(filter: String?, q: String?, sort: String?, pageNum: Long, pageSize: Long): PageResult<JobDefinitionResp> {
        val condition = combine(
            JobDefinitionRsqlFilterAdapter.parse(filter),
            JobDefinitionRsqlFilterAdapter.keyword(q),
        )
        val rows = definitionRepository.page(
            condition, JobDefinitionRsqlFilterAdapter.sort(sort), pageNum, pageSize
        )
        val latest = executionLogRepository.findLatestByHandlerNames(rows.data.map { it.handlerName })
        val beans = catalogService.beanNames()
        return PageResult(
            rows.data.map { toResp(it, latest[it.handlerName], beans) },
            rows.pagination,
        )
    }

    private fun combine(vararg conditions: Condition?): Condition {
        val parts = conditions.filterNotNull()
        return if (parts.isEmpty()) DSL.noCondition() else DSL.and(parts)
    }

    override fun get(uuid: String): JobDefinitionResp {
        val row = definitionRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.JOB_NOT_FOUND, "任务定义不存在: %s", uuid)
        val latest = executionLogRepository.findLatestByHandlerNames(listOf(row.handlerName))[row.handlerName]
        return toResp(row, latest, catalogService.beanNames())
    }

    override fun create(req: JobDefinitionCreateReq, operator: String): JobDefinitionResp {
        val kind = JobDefinitionKind.fromWire(req.kind ?: "")
            ?: throwError(ErrorCodeEnum.JOB_KIND_MISMATCH, "kind 只接受 cron | interval")
        val cron = normalizeCronIfPresent(validateCreateIdentity(kind, req.cron, req.interval_ms))

        if (definitionRepository.existsByHandlerName(req.handler_name ?: "")) {
            throwError(ErrorCodeEnum.JOB_HANDLER_ALREADY_EXISTS, "执行器 handler_name 已存在: %s", req.handler_name)
        }
        val row = definitionRepository.insert(
            JobDefinitionRepository.JobDefinitionDraft(
                handlerName = req.handler_name ?: "",
                kind = kind.wireValue,
                displayName = req.display_name,
                description = req.description,
                cron = cron,
                intervalMs = req.interval_ms,
                initialDelayMs = req.initial_delay_ms,
                param = req.param,
                retryCount = req.retry_count ?: 0,
                retryIntervalMs = req.retry_interval_ms ?: 1000,
                triggerPolicy = "scheduled",
                enabled = true,
                logPolicy = req.log_policy ?: "all",
                bizRef = req.biz_ref ?: false,
                domainTag = req.domain_tag,
                createdBy = operator,
            )
        )
        return get(row.uuid)
    }

    override fun update(uuid: String, req: JobDefinitionUpdateReq, operator: String): JobDefinitionResp {
        val row = definitionRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.JOB_NOT_FOUND, "任务定义不存在: %s", uuid)

        var cron: String? = null
        if (req.cron != null) {
            if (row.kind != JobDefinitionKind.CRON.wireValue) {
                throwError(ErrorCodeEnum.JOB_KIND_MISMATCH, "非 cron 型任务不可修改 cron")
            }
            cron = normalizeCronIfPresent(req.cron)
        }
        if (req.interval_ms != null && row.kind != JobDefinitionKind.INTERVAL.wireValue) {
            throwError(ErrorCodeEnum.JOB_KIND_MISMATCH, "非 interval 型任务不可修改 interval_ms")
        }
        req.interval_ms?.let {
            if (it <= 0) {
                throwError(ErrorCodeEnum.JOB_KIND_MISMATCH, "interval_ms 必须为正整数毫秒")
            }
        }

        definitionRepository.patch(
            id = row.id,
            updatedBy = operator,
            displayName = req.display_name,
            description = req.description,
            cron = cron,
            intervalMs = req.interval_ms,
            initialDelayMs = req.initial_delay_ms,
            param = req.param,
            retryCount = req.retry_count,
            retryIntervalMs = req.retry_interval_ms,
            enabled = req.enabled,
            logPolicy = req.log_policy,
            domainTag = req.domain_tag,
            bizRef = req.biz_ref,
        )
        return get(uuid)
    }

    // ================================ 内部 ================================

    /** 创建恒等校验：kind=cron 必有 cron、kind=interval 必有正 interval_ms */
    private fun validateCreateIdentity(kind: JobDefinitionKind, cron: String?, intervalMs: Long?): String? {
        return when (kind) {
            JobDefinitionKind.CRON ->
                cron ?: throwError(ErrorCodeEnum.JOB_KIND_MISMATCH, "kind=cron 时 cron 必填")
            JobDefinitionKind.INTERVAL -> {
                if (intervalMs == null || intervalMs <= 0) {
                    throwError(ErrorCodeEnum.JOB_KIND_MISMATCH, "kind=interval 时 interval_ms 必须为正整数毫秒")
                }
                null
            }
        }
    }

    private fun normalizeCronIfPresent(cron: String?): String? {
        if (cron == null) {
            return null
        }
        return try {
            JobCronValidator.normalizeAndValidate(cron)
        } catch (e: IllegalArgumentException) {
            throwError(ErrorCodeEnum.JOB_CRON_INVALID, e.message ?: "CRON 表达式不合法")
        }
    }

    private fun toResp(
        row: JobDefinitionRepository.JobDefinitionRow,
        latest: JobExecutionLogRepository.JobExecutionLogRow?,
        beans: Set<String>,
    ): JobDefinitionResp = JobDefinitionResp(
        uuid = row.uuid,
        displayName = row.displayName,
        description = row.description,
        handlerName = row.handlerName,
        kind = row.kind,
        cron = row.cron,
        intervalMs = row.intervalMs,
        initialDelayMs = row.initialDelayMs,
        param = row.param,
        retryCount = row.retryCount,
        retryIntervalMs = row.retryIntervalMs,
        triggerPolicy = row.triggerPolicy,
        enabled = row.enabled,
        logPolicy = row.logPolicy,
        bizRef = row.bizRef,
        domainTag = row.domainTag,
        nextFireAt = row.nextFireAt.toOffset(),
        // 直判 bean 缺席（比 基线的 next_fire_at 近似更准；manual_only 也不误报）
        handlerMissing = row.handlerName !in beans,
        lastBeginAt = latest?.beginAt.toOffset(),
        lastSuccess = latest?.success,
        lastResult = latest?.result,
        createdBy = row.createdBy,
        createdAt = row.createdAt.toOffset(),
        updatedAt = row.updatedAt.toOffset(),
    )

    private fun LocalDateTime?.toOffset(): OffsetDateTime? = this?.atOffset(ZoneOffset.UTC)
}
