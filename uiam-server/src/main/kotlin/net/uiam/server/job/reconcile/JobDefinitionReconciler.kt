package net.uiam.server.job.reconcile

import org.quartz.CronTrigger
import org.quartz.JobBuilder
import org.quartz.JobKey
import org.quartz.Scheduler
import org.quartz.SimpleTrigger
import org.quartz.TriggerKey
import org.quartz.impl.matchers.GroupMatcher
import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationContext
import org.springframework.scheduling.annotation.Scheduled
import net.uiam.job.repository.JobDefinitionRepository
import net.uiam.job.repository.JobTriggerRequestRepository
import tech.zhenbei.unilibs.job.core.SchedulerManager
import tech.zhenbei.unilibs.job.core.enums.JobDataKeyEnum
import tech.zhenbei.unilibs.job.core.handler.JobHandler
import tech.zhenbei.unilibs.job.core.handler.JobHandlerInvoker
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 任务定义对账器：job_definitions 是正本，Quartz 是投影——每轮差分把 DB 期望态
 * 收敛进调度器；console/seed 的变更 3 秒内生效，重启后从 DB 重放（D1/D8）。
 *
 * 五段（对齐既有 job-center 对账算法）：
 * ① scheduled 差分（注册/updateJob/换型重建；bean 缺席 WARN 跳过不删——部署级裁剪合法形态）
 * ② manual_only durable JobDetail 保障（triggerJob 前提）
 * ③ 孤儿清扫（按 trigger 形态分流，「正本无则删」，不误吃 durable 形态）
 * ④ 手动触发请求批消费（每轮限 20 行 FIFO）
 * ⑤ next_fire_at 回写（仅变化行——轮询写风暴护栏）
 *
 * 本类是任务中心引导件（自举不入场），住 boot 模块、不进种子体系。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
open class JobDefinitionReconciler(
    private val scheduler: Scheduler,
    private val schedulerManager: SchedulerManager,
    private val definitionRepository: JobDefinitionRepository,
    private val triggerRequestRepository: JobTriggerRequestRepository,
    private val applicationContext: ApplicationContext,
) {

    private val logger = LoggerFactory.getLogger(javaClass)

    /** in-JVM 防重入护栏（单实例 memory JobStore 假设下 fixedDelay 本不重叠，防手工并发） */
    private val reconciling = AtomicBoolean(false)

    @Scheduled(fixedDelayString = "\${uiam.job.reconcile.poll-ms:3000}", initialDelay = 5000)
    fun reconcile() {
        if (!reconciling.compareAndSet(false, true)) {
            return
        }
        try {
            doReconcile()
        } catch (e: Exception) {
            // 整轮异常只记日志、下轮重试，不炸调度线程
            logger.error("[JobReconciler] 本轮对账失败（下轮重试）", e)
        } finally {
            reconciling.set(false)
        }
    }

    private fun doReconcile() {
        val definitions = definitionRepository.findAll()
        val handlerBeans = applicationContext.getBeansOfType(JobHandler::class.java).keys
        val scheduledKeep = mutableSetOf<String>()
        val manualKeep = mutableSetOf<String>()

        // ① scheduled 差分
        for (d in definitions) {
            if (d.triggerPolicy != "scheduled" || !d.enabled) {
                continue
            }
            scheduledKeep.add(d.handlerName)
            if (d.handlerName !in handlerBeans) {
                logger.warn("[JobReconciler] handler bean 缺席，跳过注册（部署级裁剪？）: {}", d.handlerName)
                continue
            }
            try {
                syncScheduled(d)
            } catch (e: Exception) {
                logger.error("[JobReconciler] 单定义同步失败: {}", d.handlerName, e)
            }
        }

        // ② manual_only durable 保障
        for (d in definitions) {
            if (d.triggerPolicy != "manual_only" || !d.enabled) {
                continue
            }
            manualKeep.add(d.handlerName)
            if (d.handlerName !in handlerBeans) {
                logger.warn("[JobReconciler] handler bean 缺席，跳过 durable 保障: {}", d.handlerName)
                continue
            }
            try {
                ensureDurableJob(d)
            } catch (e: Exception) {
                logger.error("[JobReconciler] durable 保障失败: {}", d.handlerName, e)
            }
        }

        // ③ 孤儿清扫：按 trigger 形态分流（正本无则删；在途手动瞬时 trigger 不动）
        for (jobKey in scheduler.getJobKeys(GroupMatcher.anyJobGroup())) {
            val name = jobKey.name
            val triggers = scheduler.getTriggersOfJob(jobKey)
            val hasOwnTrigger = triggers.any { it.key.name == name }
            val keep = when {
                hasOwnTrigger -> name in scheduledKeep
                triggers.isNotEmpty() -> true // 仅剩瞬时 MT_* trigger（手动在途），不动
                else -> name in manualKeep
            }
            if (!keep) {
                try {
                    schedulerManager.deleteJob(name)
                    logger.info("[JobReconciler] 孤儿清扫: {}", name)
                } catch (e: Exception) {
                    logger.error("[JobReconciler] 孤儿清扫失败: {}", name, e)
                }
            }
        }

        // ④ 手动触发请求消费
        consumeTriggerRequests(definitions, handlerBeans)

        // ⑤ next_fire_at 回写
        writeBackNextFireTimes(definitions, handlerBeans)
    }

    // ================================ ① scheduled 差分 ================================

    private fun syncScheduled(d: JobDefinitionRepository.JobDefinitionRow) {
        val existing = scheduler.getTrigger(TriggerKey(d.handlerName))
        if (existing == null) {
            // manual_only 翻回 scheduled 时，durable JobDetail 会顶掉同名注册——先清
            if (scheduler.checkExists(JobKey(d.handlerName))) {
                schedulerManager.deleteJob(d.handlerName)
            }
            register(d)
            return
        }

        if (d.kind == "cron") {
            if (jobIdDiffers(d) || existing !is CronTrigger) {
                schedulerManager.deleteJob(d.handlerName)
                register(d)
            } else if (cronDrifted(existing, d) || dataDrifted(existing.jobDataMap, d)) {
                schedulerManager.updateJob(
                    jobHandlerName = d.handlerName,
                    jobHandlerParam = d.param,
                    cronExpression = SchedulerManager.normalizeCron(d.cron ?: ""),
                    retryCount = d.retryCount,
                    retryInterval = d.retryIntervalMs,
                )
            }
        } else {
            // interval 型 SimpleTrigger 无 update 语义：漂移即删+重建
            if (jobIdDiffers(d) || existing !is SimpleTrigger) {
                schedulerManager.deleteJob(d.handlerName)
                register(d)
            } else if (existing.repeatInterval != (d.intervalMs ?: 0L) || dataDrifted(existing.jobDataMap, d)) {
                schedulerManager.deleteJob(d.handlerName)
                register(d)
            }
        }
    }

    private fun register(d: JobDefinitionRepository.JobDefinitionRow) {
        if (d.kind == "cron") {
            schedulerManager.addJob(
                jobId = d.id,
                jobHandlerName = d.handlerName,
                jobHandlerParam = d.param,
                cronExpression = d.cron ?: "",
                retryCount = d.retryCount,
                retryInterval = d.retryIntervalMs,
            )
        } else {
            schedulerManager.addIntervalJob(
                jobId = d.id,
                jobHandlerName = d.handlerName,
                jobHandlerParam = d.param,
                intervalMs = d.intervalMs ?: 60_000L,
                initialDelayMs = d.initialDelayMs ?: 0L,
                retryCount = d.retryCount,
                retryInterval = d.retryIntervalMs,
            )
        }
    }

    /** JobDetail 侧 JOB_ID ≠ 正本行 id（定义删后重建同 handler）→ 强制重建 */
    private fun jobIdDiffers(d: JobDefinitionRepository.JobDefinitionRow): Boolean {
        val jobId = scheduler.getJobDetail(JobKey(d.handlerName))?.jobDataMap
            ?.get(JobDataKeyEnum.JOB_ID.name) as? Long
        return jobId != d.id
    }

    /** Quartz 存原串，与归一正本同形可比 */
    private fun cronDrifted(trigger: CronTrigger, d: JobDefinitionRepository.JobDefinitionRow): Boolean =
        trigger.cronExpression != SchedulerManager.normalizeCron(d.cron ?: "")

    /** param/retry 全在 trigger 侧 JobDataMap（SchedulerManager.buildTrigger 放入） */
    private fun dataDrifted(map: org.quartz.JobDataMap, d: JobDefinitionRepository.JobDefinitionRow): Boolean {
        val param = map.getString(JobDataKeyEnum.JOB_HANDLER_PARAM.name)
        val retryCount = map[JobDataKeyEnum.JOB_RETRY_COUNT.name] as? Int ?: 0
        val retryInterval = map[JobDataKeyEnum.JOB_RETRY_INTERVAL.name] as? Int ?: 1000
        return param != d.param || retryCount != d.retryCount || retryInterval != d.retryIntervalMs
    }

    // ================================ ② durable 保障 ================================

    private fun ensureDurableJob(d: JobDefinitionRepository.JobDefinitionRow) {
        if (scheduler.checkExists(JobKey(d.handlerName))) {
            return
        }
        val durable = JobBuilder.newJob(JobHandlerInvoker::class.java)
            .withIdentity(d.handlerName)
            .usingJobData(JobDataKeyEnum.JOB_ID.name, d.id)
            .usingJobData(JobDataKeyEnum.JOB_HANDLER_NAME.name, d.handlerName)
            .storeDurably(true)
            .build()
        scheduler.addJob(durable, false)
    }

    // ================================ ④ 手动触发消费 ================================

    private fun consumeTriggerRequests(
        definitions: List<JobDefinitionRepository.JobDefinitionRow>,
        handlerBeans: Set<String>,
    ) {
        val pending = triggerRequestRepository.findPending(TRIGGER_BATCH_LIMIT)
        for (request in pending) {
            try {
                val definition = definitions.firstOrNull { it.handlerName == request.handlerName }
                val failReason = validateForTrigger(definition, request.handlerName, handlerBeans)
                if (failReason != null) {
                    triggerRequestRepository.markFailed(request.id, failReason, LocalDateTime.now())
                    continue
                }
                val param = request.paramOverride ?: definition!!.param
                schedulerManager.triggerJob(
                    jobId = definition!!.id,
                    jobHandlerName = definition.handlerName,
                    jobHandlerParam = param,
                    triggerSource = "manual",
                    triggeredBy = request.requestedBy,
                    requestUuid = request.uuid,
                )
                triggerRequestRepository.markDone(request.id, LocalDateTime.now())
            } catch (e: Exception) {
                // 行不滞留 pending：执行异常也回写 failed
                triggerRequestRepository.markFailed(
                    request.id,
                    (e.message ?: e.javaClass.simpleName).take(500),
                    LocalDateTime.now(),
                )
                logger.error("[JobReconciler] 手动触发消费失败: handler={}", request.handlerName, e)
            }
        }
    }

    private fun validateForTrigger(
        definition: JobDefinitionRepository.JobDefinitionRow?,
        handlerName: String,
        handlerBeans: Set<String>,
    ): String? = when {
        definition == null -> "任务定义不存在: $handlerName"
        !definition.enabled -> "任务已停用: ${definition.handlerName}"
        handlerName !in handlerBeans -> "执行器 bean 缺席: $handlerName"
        else -> null
    }

    // ================================ ⑤ next_fire_at 回写 ================================

    private fun writeBackNextFireTimes(
        definitions: List<JobDefinitionRepository.JobDefinitionRow>,
        handlerBeans: Set<String>,
    ) {
        for (d in definitions) {
            val nextFireAt = if (d.triggerPolicy == "scheduled" && d.enabled && d.handlerName in handlerBeans) {
                scheduler.getTrigger(TriggerKey(d.handlerName))?.nextFireTime
                    ?.toInstant()?.atZone(ZoneOffset.UTC)?.toLocalDateTime()
            } else {
                null
            }
            if (nextFireAt != d.nextFireAt) {
                definitionRepository.updateNextFireTime(d.id, nextFireAt)
            }
        }
    }

    private companion object {
        /** 单轮触发请求消费上限（防单轮过载；FIFO 由 requested_at 升序保证） */
        const val TRIGGER_BATCH_LIMIT = 20
    }
}
