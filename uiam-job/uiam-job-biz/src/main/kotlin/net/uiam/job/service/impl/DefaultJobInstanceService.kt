package net.uiam.job.service.impl

import org.jooq.impl.DSL
import org.slf4j.LoggerFactory
import org.springframework.dao.DuplicateKeyException
import org.springframework.stereotype.Service
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.TenantRepository
import net.uiam.job.alert.JobFailureAlert
import net.uiam.job.alert.JobFailureAlertPort
import net.uiam.job.domain.req.InstanceExecutionUpdate
import net.uiam.job.domain.req.JobInstanceCreateReq
import net.uiam.job.domain.resp.JobInstanceResp
import net.uiam.job.repository.JobInstanceRepository
import net.uiam.job.search.JobInstanceRsqlFilterAdapter
import net.uiam.job.service.IJobInstanceService
import net.uiam.job.service.JobInstanceLifecycleRegistry
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime
import java.time.ZoneOffset

/**
 * 任务实例服务（中心工单统一家）。
 *
 * 失败告警双挂点之一：updateExecution 的 failed 转移触发
 * （另一挂点在执行日志失败终态——裸调度执行不经实例层）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Service
open class DefaultJobInstanceService(
    private val instanceRepository: JobInstanceRepository,
    private val lifecycleRegistry: JobInstanceLifecycleRegistry,
    private val tenantRepository: TenantRepository,
    private val failureAlertPort: JobFailureAlertPort,
) : IJobInstanceService {

    private val logger = LoggerFactory.getLogger(javaClass)

    companion object {
        private val TERMINAL_STATUSES = setOf("succeeded", "failed", "canceled")

        /** 认领扫描候选数（FIFO 前 N 里逐个 CAS，正常一轮即中） */
        private const val CANDIDATE_SCAN_LIMIT = 10
    }

    override fun create(req: JobInstanceCreateReq, operator: String): JobInstanceResp {
        val tenantId = req.tenant_uuid?.let { tenantUuid ->
            tenantRepository.findTenantByUuid(tenantUuid)?.id
                ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: %s", tenantUuid)
        }
        val row = try {
            instanceRepository.insert(
                kind = req.kind ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "kind 必填"),
                handlerName = req.handler_name,
                definitionUuid = req.definition_uuid,
                domainStatus = req.domain_status,
                idemKey = req.idem_key,
                bizRef = req.biz_ref,
                triggerSource = req.trigger_source,
                tenantId = tenantId,
                createdBy = operator,
            )
        } catch (e: DuplicateKeyException) {
            throwError(ErrorCodeEnum.JOB_INSTANCE_IDEM_CONFLICT, "实例幂等键冲突: kind=%s idem=%s", req.kind, req.idem_key)
        }
        return toResp(row)
    }

    override fun updateExecution(instanceUuid: String, update: InstanceExecutionUpdate) {
        val row = instanceRepository.findByUuid(instanceUuid)
            ?: throwError(ErrorCodeEnum.JOB_INSTANCE_NOT_FOUND, "任务实例不存在: %s", instanceUuid)
        val newStatus = update.status
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "status 必填")

        if (row.status in TERMINAL_STATUSES) {
            throwError(ErrorCodeEnum.JOB_INSTANCE_TERMINAL, "实例已终态（%s），不可再变更状态", row.status)
        }

        val now = LocalDateTime.now()
        val beginAt = if (newStatus == "running" && row.beginAt == null) now else null
        val endAt = if (newStatus in TERMINAL_STATUSES) now else null
        instanceRepository.patchExecution(
            id = row.id,
            status = newStatus,
            domainStatus = update.domain_status,
            progress = update.progress,
            message = update.message,
            beginAt = beginAt,
            endAt = endAt,
        )

        // failed 转移 → 失败告警（旁路，抖动不得打断终态写路径）
        if (newStatus == "failed" && row.status != "failed") {
            try {
                failureAlertPort.onJobFailed(
                    JobFailureAlert(
                        instanceUuid = row.uuid,
                        kind = row.kind,
                        handlerName = row.handlerName,
                        tenantId = row.tenantId,
                        message = update.message ?: "instance failed",
                    )
                )
            } catch (e: Exception) {
                logger.warn("[JobInstance] 失败告警投递异常（已吞并）instance={}", row.uuid, e)
            }
        }
    }

    override fun pageByFilter(filter: String?, q: String?, sort: String?, pageNum: Long, pageSize: Long): PageResult<JobInstanceResp> {
        val parts = listOfNotNull(
            JobInstanceRsqlFilterAdapter.parse(filter),
            JobInstanceRsqlFilterAdapter.keyword(q),
        )
        val condition = if (parts.isEmpty()) DSL.noCondition() else DSL.and(parts)

        val rows = instanceRepository.page(
            condition,
            JobInstanceRsqlFilterAdapter.sort(sort),
            pageNum,
            pageSize,
        )
        return PageResult(rows.data.map(::toResp), rows.pagination)
    }

    override fun claimPending(kinds: Collection<String>): JobInstanceResp? {
        if (kinds.isEmpty()) {
            throwError(ErrorCodeEnum.JOB_CLAIM_KINDS_EMPTY, "认领的实例种类列表不能为空")
        }
        val candidates = instanceRepository.findPendingByKinds(kinds, CANDIDATE_SCAN_LIMIT)
        for (candidate in candidates) {
            val claimed = instanceRepository.claimCas(candidate.id, LocalDateTime.now())
            if (claimed > 0) {
                return instanceRepository.findById(candidate.id)?.let(::toResp)
            }
            // CAS 失败 = 被别的进程抢走，继续下一个候选
        }
        return null
    }

    override fun get(uuid: String): JobInstanceResp {
        val row = instanceRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.JOB_INSTANCE_NOT_FOUND, "任务实例不存在: %s", uuid)
        return toResp(row)
    }

    override fun cancel(uuid: String, operator: String) = routeLifecycle(uuid, operator, "取消") { it.cancel(uuid, operator) }

    override fun pause(uuid: String, operator: String) = routeLifecycle(uuid, operator, "暂停") { it.pause(uuid, operator) }

    override fun resume(uuid: String, operator: String) = routeLifecycle(uuid, operator, "恢复") { it.resume(uuid, operator) }

    private fun routeLifecycle(uuid: String, operator: String, verb: String, action: (net.uiam.job.job.JobInstanceLifecyclePort) -> Unit) {
        val row = instanceRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.JOB_INSTANCE_NOT_FOUND, "任务实例不存在: %s", uuid)
        val port = lifecycleRegistry.findByKind(row.kind)
        if (port == null) {
            throwError(ErrorCodeEnum.JOB_LIFECYCLE_UNSUPPORTED, "该类型实例暂不支持$verb: kind=%s", row.kind)
        }
        try {
            action(port)
        } catch (e: UnsupportedOperationException) {
            throwError(ErrorCodeEnum.JOB_LIFECYCLE_UNSUPPORTED, e.message ?: "该类型实例暂不支持$verb")
        }
    }

    private fun toResp(row: JobInstanceRepository.JobInstanceRow): JobInstanceResp = JobInstanceResp(
        uuid = row.uuid,
        kind = row.kind,
        handlerName = row.handlerName,
        definitionUuid = row.definitionUuid,
        status = row.status,
        domainStatus = row.domainStatus,
        progress = row.progress,
        message = row.message,
        idemKey = row.idemKey,
        bizRef = row.bizRef,
        triggerSource = row.triggerSource,
        createdBy = row.createdBy,
        beginAt = row.beginAt?.atOffset(ZoneOffset.UTC),
        endAt = row.endAt?.atOffset(ZoneOffset.UTC),
        createdAt = row.createdAt?.atOffset(ZoneOffset.UTC),
        updatedAt = row.updatedAt?.atOffset(ZoneOffset.UTC),
    )
}
