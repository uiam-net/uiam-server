package net.uiam.server.job.reconcile

import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.quartz.CronTrigger
import org.quartz.JobKey
import org.quartz.Scheduler
import org.quartz.Trigger
import org.quartz.TriggerKey
import org.quartz.impl.matchers.GroupMatcher
import org.springframework.context.ApplicationContext
import net.uiam.job.repository.JobDefinitionRepository
import net.uiam.job.repository.JobTriggerRequestRepository
import tech.zhenbei.unilibs.job.core.SchedulerManager
import tech.zhenbei.unilibs.job.core.handler.JobHandler
import java.time.LocalDateTime
import java.util.Date

/**
 * 对账器单测（mock Quartz）：新定义注册、cron 漂移 updateJob、孤儿清扫、
 * 手动触发消费校验、next_fire_at 仅变化回写。
 */
class JobDefinitionReconcilerTest {

    private val scheduler = Mockito.mock(Scheduler::class.java)
    private val schedulerManager = Mockito.mock(SchedulerManager::class.java)
    private val definitionRepository = Mockito.mock(JobDefinitionRepository::class.java)
    private val triggerRequestRepository = Mockito.mock(JobTriggerRequestRepository::class.java)
    private val applicationContext = Mockito.mock(ApplicationContext::class.java)

    private val reconciler = JobDefinitionReconciler(
        scheduler, schedulerManager, definitionRepository, triggerRequestRepository, applicationContext
    )

    // Mockito 5 空匹配器兜底 + Quartz 泛型具化
    private fun anyGroupMatcher(): GroupMatcher<JobKey> =
        Mockito.any() ?: GroupMatcher.anyJobGroup()

    private fun anyIntArg(): Int = Mockito.any<Int>() ?: 1

    private fun anyTime(): java.time.LocalDateTime = Mockito.any() ?: java.time.LocalDateTime.now()

    private val capturedMarkResults = mutableListOf<Pair<String, Array<Any?>>>()

    private fun stubMarkCalls() {
        Mockito.`when`(triggerRequestRepository.markDone(Mockito.anyLong(), anyTime()))
            .thenAnswer { capturedMarkResults.add("done" to it.arguments); 1 }
        Mockito.`when`(triggerRequestRepository.markFailed(Mockito.anyLong(), Mockito.anyString(), anyTime()))
            .thenAnswer { capturedMarkResults.add("failed" to it.arguments); 1 }
    }

    private fun jobDetailWithId(id: Long): org.quartz.JobDetail =
        org.quartz.impl.JobDetailImpl().apply {
            name = "demoJobHandler"
            jobDataMap = org.quartz.JobDataMap().apply { put("JOB_ID", id) }
        }

    private fun row(
        id: Long = 1L,
        handlerName: String = "demoJobHandler",
        cron: String = "0 5 * * * ?",
        enabled: Boolean = true,
        nextFireAt: LocalDateTime? = null,
    ) = JobDefinitionRepository.JobDefinitionRow(
        id = id, uuid = "uuid-$id", displayName = null, description = null,
        handlerName = handlerName, kind = "cron", cron = cron, intervalMs = null,
        initialDelayMs = null, param = null, retryCount = 0, retryIntervalMs = 1000,
        triggerPolicy = "scheduled", enabled = enabled, logPolicy = "all", bizRef = false,
        domainTag = null, nextFireAt = nextFireAt, createdBy = "seed", updatedBy = null,
        createdAt = null, updatedAt = null,
    )

    private fun beanNamesPresent(vararg names: String) {
        val beans = names.associateWith { Mockito.mock(JobHandler::class.java) }
        Mockito.`when`(applicationContext.getBeansOfType(JobHandler::class.java)).thenReturn(beans)
    }

    private fun noOrphans() {
        Mockito.`when`(scheduler.getJobKeys(anyGroupMatcher())).thenReturn(emptySet())
    }

    private fun noRequests() {
        Mockito.`when`(triggerRequestRepository.findPending(anyIntArg())).thenReturn(emptyList())
    }

    private fun requestRow(id: Long, uuid: String, paramOverride: String?, requestedBy: String) =
        JobTriggerRequestRepository.JobTriggerRequestRow(
            id = id, uuid = uuid, handlerName = "demoJobHandler", paramOverride = paramOverride,
            requestedBy = requestedBy, requestedAt = LocalDateTime.now(), pickedAt = null,
            status = "pending", failReason = null,
        )

    @Test
    fun `新定义注册进 Quartz`() {
        Mockito.`when`(definitionRepository.findAll()).thenReturn(listOf(row()))
        beanNamesPresent("demoJobHandler")
        Mockito.`when`(scheduler.getTrigger(TriggerKey.triggerKey("demoJobHandler"))).thenReturn(null)
        Mockito.`when`(scheduler.checkExists(JobKey.jobKey("demoJobHandler"))).thenReturn(false)
        noOrphans()
        noRequests()

        reconciler.reconcile()

        Mockito.verify(schedulerManager).addJob(1L, "demoJobHandler", null, "0 5 * * * ?", 0, 1000)
    }

    @Test
    fun `cron 漂移只重挂 trigger`() {
        Mockito.`when`(definitionRepository.findAll()).thenReturn(listOf(row(cron = "0 9 * * * ?")))
        beanNamesPresent("demoJobHandler")
        val trigger = Mockito.mock(CronTrigger::class.java)
        Mockito.`when`(trigger.cronExpression).thenReturn("0 5 * * * ?")
        Mockito.`when`(trigger.key).thenReturn(TriggerKey.triggerKey("demoJobHandler"))
        Mockito.`when`(trigger.jobDataMap).thenReturn(org.quartz.JobDataMap())
        Mockito.`when`(scheduler.getTrigger(TriggerKey.triggerKey("demoJobHandler"))).thenReturn(trigger)
        Mockito.`when`(scheduler.getJobDetail(JobKey.jobKey("demoJobHandler"))).thenReturn(jobDetailWithId(1L))
        noOrphans()
        noRequests()

        reconciler.reconcile()

        Mockito.verify(schedulerManager).updateJob("demoJobHandler", null, "0 9 * * * ?", 0, 1000)
        Mockito.verify(schedulerManager, Mockito.never()).deleteJob(Mockito.anyString())
    }

    @Test
    fun `孤儿清扫只删正本无且无在途触发器的 job`() {
        Mockito.`when`(definitionRepository.findAll()).thenReturn(emptyList())
        beanNamesPresent()
        val orphan = JobKey.jobKey("ghostJobHandler")
        Mockito.`when`(scheduler.getJobKeys(anyGroupMatcher())).thenReturn(setOf(orphan))
        Mockito.`when`(scheduler.getTriggersOfJob(orphan)).thenReturn(emptyList<Trigger>())
        noRequests()

        reconciler.reconcile()

        Mockito.verify(schedulerManager).deleteJob("ghostJobHandler")
    }

    @Test
    fun `手动触发请求消费走 manual 三键并置 done`() {
        Mockito.`when`(definitionRepository.findAll()).thenReturn(listOf(row()))
        beanNamesPresent("demoJobHandler")
        noOrphans()
        Mockito.`when`(triggerRequestRepository.findPending(anyIntArg()))
            .thenReturn(listOf(requestRow(11L, "req-uuid", "7", "alice")))

        stubMarkCalls()

        reconciler.reconcile()

        Mockito.verify(schedulerManager).triggerJob(1L, "demoJobHandler", "7", "manual", "alice", "req-uuid")
        org.junit.jupiter.api.Assertions.assertEquals(1, capturedMarkResults.size)
        org.junit.jupiter.api.Assertions.assertEquals("done", capturedMarkResults[0].first)
        org.junit.jupiter.api.Assertions.assertEquals(11L, capturedMarkResults[0].second[0])
    }

    @Test
    fun `停用定义的手动触发回写 failed`() {
        Mockito.`when`(definitionRepository.findAll()).thenReturn(listOf(row(enabled = false)))
        beanNamesPresent("demoJobHandler")
        noOrphans()
        Mockito.`when`(triggerRequestRepository.findPending(anyIntArg()))
            .thenReturn(listOf(requestRow(12L, "req-uuid-2", null, "bob")))

        stubMarkCalls()

        reconciler.reconcile()

        org.junit.jupiter.api.Assertions.assertEquals(1, capturedMarkResults.size)
        org.junit.jupiter.api.Assertions.assertEquals("failed", capturedMarkResults[0].first)
        org.junit.jupiter.api.Assertions.assertEquals(12L, capturedMarkResults[0].second[0])
        org.junit.jupiter.api.Assertions.assertTrue(
            (capturedMarkResults[0].second[1] as String).contains("停用"),
            "fail_reason 应含停用提示，实际：${capturedMarkResults.getOrNull(0)?.second?.get(1)}"
        )
        Mockito.verifyNoInteractions(schedulerManager)
    }

    @Test
    fun `next_fire_at 仅变化行回写`() {
        Mockito.`when`(definitionRepository.findAll()).thenReturn(listOf(row(nextFireAt = null)))
        beanNamesPresent("demoJobHandler")
        Mockito.`when`(scheduler.getTrigger(TriggerKey.triggerKey("demoJobHandler"))).thenReturn(null)
        noOrphans()
        noRequests()

        reconciler.reconcile()

        // trigger 缺席 → next_fire_at 仍为 null → 不回写
        Mockito.verify(definitionRepository, Mockito.never()).updateNextFireTime(Mockito.anyLong(), anyTime())

        // 有 trigger 且 nextFireTime 变化 → 回写
        val trigger = Mockito.mock(CronTrigger::class.java)
        Mockito.`when`(trigger.nextFireTime).thenReturn(Date())
        Mockito.`when`(trigger.cronExpression).thenReturn("0 5 * * * ?")
        Mockito.`when`(trigger.key).thenReturn(TriggerKey.triggerKey("demoJobHandler"))
        Mockito.`when`(trigger.jobDataMap).thenReturn(org.quartz.JobDataMap())
        Mockito.`when`(scheduler.getTrigger(TriggerKey.triggerKey("demoJobHandler"))).thenReturn(trigger)
        Mockito.`when`(scheduler.getJobDetail(JobKey.jobKey("demoJobHandler"))).thenReturn(jobDetailWithId(1L))

        reconciler.reconcile()
        Mockito.verify(definitionRepository).updateNextFireTime(Mockito.anyLong(), anyTime())
    }
}
