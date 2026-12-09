package net.uiam.job.executionlog

import org.slf4j.LoggerFactory
import org.springframework.scheduling.annotation.Async
import org.springframework.stereotype.Service
import net.uiam.job.alert.JobFailureAlert
import net.uiam.job.alert.JobFailureAlertPort
import net.uiam.job.repository.JobDefinitionRepository
import net.uiam.job.repository.JobExecutionLogRepository
import tech.zhenbei.unilibs.job.core.service.JobLogFrameworkService
import java.time.LocalDateTime
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * unilibs-job JobLogFrameworkService 的 jOOQ 落库实现（执行历史正本）。
 *
 * - 8 参新 SPI：触发来源三键落 trigger_source/triggered_by/request_uuid 列；
 * - failures_only 分流：仅 scheduled 触发走负哨兵 + PendingContext
 *   （成功即吞、失败补插整行）；manual 恒记日志——console 按 request_uuid 轮询依赖它；
 * - biz_ref 盖章：每次执行开始回查定义（handler_name 有 uk），console 手改
 *   log_policy/biz_ref 后下一跳立即生效（故意不缓存）；
 * - 失败告警双挂点之二：updateJobLogResultAsync 失败终态触发（裸调度执行不经实例层）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Service
open class JooqJobLogFrameworkService(
    private val definitionRepository: JobDefinitionRepository,
    private val executionLogRepository: JobExecutionLogRepository,
    private val failureAlertPort: JobFailureAlertPort,
) : JobLogFrameworkService {

    private val logger = LoggerFactory.getLogger(javaClass)

    /** failures_only 在途上下文（量级 = 在途的 failures_only 定时执行数，个位数） */
    private data class PendingContext(
        val handlerName: String,
        val handlerParam: String?,
        val executeIndex: Int,
        val triggerSource: String,
        val triggeredBy: String?,
        val requestUuid: String?,
        val beginTime: LocalDateTime,
    )

    private val pendingContexts = ConcurrentHashMap<Long, PendingContext>()

    /** 哨兵 id 序列（恒负、进程内唯一，不与表内雪花 id 恒正值冲突） */
    private val sentinelSeq = AtomicLong(0)

    // ================================ SPI ================================

    /** 旧 5 参签名（缺省触发来源三键）——框架 5.0.7+ 恒走 8 参，此处仅闭合抽象 */
    override fun createJobLog(
        jobId: Long,
        beginTime: LocalDateTime,
        jobHandlerName: String,
        jobHandlerParam: String?,
        executeIndex: Int,
    ): Long = createJobLog(
        jobId, beginTime, jobHandlerName, jobHandlerParam, executeIndex,
        "scheduled", null, null,
    )

    override fun createJobLog(
        jobId: Long,
        beginTime: LocalDateTime,
        jobHandlerName: String,
        jobHandlerParam: String?,
        executeIndex: Int,
        triggerSource: String,
        triggeredBy: String?,
        requestUuid: String?,
    ): Long {
        val definition = definitionRepository.findByHandlerName(jobHandlerName)

        // failures_only 仅对 scheduled 生效；manual 恒记（request_uuid 轮询契约）
        if (definition?.logPolicy == "failures_only" && triggerSource == "scheduled") {
            val sentinelId = sentinelSeq.decrementAndGet()
            pendingContexts[sentinelId] = PendingContext(
                handlerName = jobHandlerName,
                handlerParam = jobHandlerParam,
                executeIndex = executeIndex,
                triggerSource = triggerSource,
                triggeredBy = triggeredBy,
                requestUuid = requestUuid,
                beginTime = beginTime,
            )
            return sentinelId
        }

        val bizRef = if (definition?.bizRef == true) jobHandlerParam else null
        return executionLogRepository.insert(
            handlerName = jobHandlerName,
            handlerParam = jobHandlerParam,
            executeIndex = executeIndex,
            beginAt = beginTime,
            triggerSource = triggerSource,
            triggeredBy = triggeredBy,
            requestUuid = requestUuid,
            bizRef = bizRef,
            instanceUuid = null,
        )
    }

    @Async
    override fun updateJobLogResultAsync(
        logId: Long,
        endTime: LocalDateTime,
        duration: Int,
        success: Boolean,
        result: String?,
    ) {
        if (logId < 0) {
            handleSentinelUpdate(logId, endTime, duration, success, result)
            return
        }

        val row = executionLogRepository.findById(logId)
        executionLogRepository.updateResult(
            id = logId,
            endAt = endTime,
            durationMs = duration.toLong(),
            success = success,
            result = result,
        )
        if (!success && row != null) {
            fireFailureAlert(row.handlerName, result)
        }
    }

    // ================================ failures_only 哨兵 ================================

    private fun handleSentinelUpdate(
        sentinelId: Long,
        endTime: LocalDateTime,
        duration: Int,
        success: Boolean,
        result: String?,
    ) {
        val context = pendingContexts.remove(sentinelId)
        if (context == null) {
            // JVM 重启丢上下文：哨兵行本就是被吞语义，放弃不炸调度线程
            logger.warn("[JobLog] 哨兵上下文缺失（进程重启丢失），放弃补插 sentinelId={}", sentinelId)
            return
        }
        if (success) {
            return // 成功即吞——failures_only 的全部分量
        }
        // 失败：补插整行，begin_at 以 endTime - duration 重建 create 时刻
        val definition = definitionRepository.findByHandlerName(context.handlerName)
        executionLogRepository.insert(
            handlerName = context.handlerName,
            handlerParam = context.handlerParam,
            executeIndex = context.executeIndex,
            beginAt = endTime.minusNanos(duration * 1_000_000L),
            triggerSource = context.triggerSource,
            triggeredBy = context.triggeredBy,
            requestUuid = context.requestUuid,
            bizRef = if (definition?.bizRef == true) context.handlerParam else null,
            instanceUuid = null,
        )
        fireFailureAlert(context.handlerName, result)
    }

    private fun fireFailureAlert(handlerName: String, result: String?) {
        try {
            failureAlertPort.onJobFailed(
                JobFailureAlert(
                    instanceUuid = null,
                    kind = null,
                    handlerName = handlerName,
                    tenantId = null,
                    message = result?.take(500) ?: "job execution failed",
                )
            )
        } catch (e: Exception) {
            logger.warn("[JobLog] 失败告警投递异常（已吞并）handler={}", handlerName, e)
        }
    }
}
