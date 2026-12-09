package net.uiam.job.executionlog

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.job.alert.JobFailureAlertPort
import net.uiam.job.repository.JobDefinitionRepository
import net.uiam.job.repository.JobExecutionLogRepository
import java.time.LocalDateTime

/**
 * JobLog SPI 落库实现单测：failures_only 负哨兵分流、manual 恒记、biz_ref 盖章、失败告警。
 *
 * 注：insert 参数断言走「stub 捕获实参」模式（verify + eq 在 Kotlin 非空参数上会 NPE，
 * 见 DefaultJobTriggerServiceTest 注释）。
 */
class JooqJobLogFrameworkServiceTest {

    private val definitionRepository = Mockito.mock(JobDefinitionRepository::class.java)
    private val executionLogRepository = Mockito.mock(JobExecutionLogRepository::class.java)
    private val alertPort = Mockito.mock(JobFailureAlertPort::class.java)
    private val service = JooqJobLogFrameworkService(definitionRepository, executionLogRepository, alertPort)

    private val capturedInserts = mutableListOf<Array<Any?>>()

    // Mockito 5 空匹配器兜底（非空参数需占位值）
    private fun anyTime(): LocalDateTime = Mockito.any() ?: LocalDateTime.now()

    private fun anyAlert(): net.uiam.job.alert.JobFailureAlert =
        Mockito.any() ?: net.uiam.job.alert.JobFailureAlert(
            instanceUuid = null, kind = null, handlerName = "fallback", tenantId = null, message = "x",
        )

    private fun stubInsertReturning(logId: Long) {
        Mockito.`when`(
            executionLogRepository.insert(
                Mockito.anyString(), Mockito.any(), Mockito.anyInt(), anyTime(),
                Mockito.anyString(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(),
            )
        ).thenAnswer {
            capturedInserts.add(it.arguments)
            logId
        }
    }

    private fun row(logPolicy: String = "all", bizRef: Boolean = false) =
        JobDefinitionRepository.JobDefinitionRow(
            id = 1L, uuid = "uuid-1", displayName = null, description = null,
            handlerName = "demoJobHandler", kind = "cron", cron = null, intervalMs = null,
            initialDelayMs = null, param = null, retryCount = 0, retryIntervalMs = 1000,
            triggerPolicy = "scheduled", enabled = true, logPolicy = logPolicy, bizRef = bizRef,
            domainTag = null, nextFireAt = null, createdBy = "seed", updatedBy = null,
            createdAt = null, updatedAt = null,
        )

    @Test
    fun `log_policy=all 定时执行同步落行`() {
        Mockito.`when`(definitionRepository.findByHandlerName("demoJobHandler")).thenReturn(row())
        stubInsertReturning(100L)

        val logId = service.createJobLog(1L, LocalDateTime.now(), "demoJobHandler", "p", 1, "scheduled", null, null)
        assertTrue(logId > 0)
        // biz_ref=false：bizRef 列为 null
        assertEquals(null, capturedInserts[0][7])
    }

    @Test
    fun `failures_only 定时执行返回负哨兵且成功被吞`() {
        Mockito.`when`(definitionRepository.findByHandlerName("demoJobHandler")).thenReturn(row(logPolicy = "failures_only"))

        val logId = service.createJobLog(1L, LocalDateTime.now(), "demoJobHandler", "p", 1, "scheduled", null, null)
        assertTrue(logId < 0, "failures_only 定时执行应返回负哨兵 id")

        service.updateJobLogResultAsync(logId, LocalDateTime.now(), 10, true, "ok")
        // 成功即吞：不补插、不告警
        assertEquals(0, capturedInserts.size)
        Mockito.verifyNoInteractions(alertPort)
    }

    @Test
    fun `failures_only 失败补插整行并触发告警`() {
        Mockito.`when`(definitionRepository.findByHandlerName("demoJobHandler")).thenReturn(row(logPolicy = "failures_only"))
        stubInsertReturning(101L)

        val logId = service.createJobLog(1L, LocalDateTime.now(), "demoJobHandler", "p", 1, "scheduled", null, null)
        val endTime = LocalDateTime.now()
        service.updateJobLogResultAsync(logId, endTime, 20, false, "boom")

        // 补插整行：handler/param/index/触发三键齐备
        assertEquals(1, capturedInserts.size)
        assertEquals("demoJobHandler", capturedInserts[0][0])
        assertEquals("p", capturedInserts[0][1])
        assertEquals(1, capturedInserts[0][2])
        assertEquals("scheduled", capturedInserts[0][4])
        Mockito.verify(alertPort).onJobFailed(anyAlert())
    }

    @Test
    fun `failures_only 手动触发恒记日志`() {
        Mockito.`when`(definitionRepository.findByHandlerName("demoJobHandler")).thenReturn(row(logPolicy = "failures_only"))
        stubInsertReturning(102L)

        val logId = service.createJobLog(1L, LocalDateTime.now(), "demoJobHandler", "p", 1, "manual", "alice", "req-1")
        assertTrue(logId > 0, "manual 触发恒记日志（console request_uuid 轮询契约）")
        assertEquals(1, capturedInserts.size)
        assertEquals("manual", capturedInserts[0][4])
        assertEquals("alice", capturedInserts[0][5])
        assertEquals("req-1", capturedInserts[0][6])
    }

    @Test
    fun `biz_ref 定义盖章 param 原值`() {
        Mockito.`when`(definitionRepository.findByHandlerName("demoJobHandler")).thenReturn(row(bizRef = true))
        stubInsertReturning(103L)

        service.createJobLog(1L, LocalDateTime.now(), "demoJobHandler", "tenant-42", 1, "scheduled", null, null)
        assertEquals("tenant-42", capturedInserts[0][7])
    }

    @Test
    fun `普通执行失败触发告警`() {
        Mockito.`when`(definitionRepository.findByHandlerName("demoJobHandler")).thenReturn(row())
        stubInsertReturning(104L)
        Mockito.`when`(executionLogRepository.findById(104L)).thenReturn(
            JobExecutionLogRepository.JobExecutionLogRow(
                id = 104L, uuid = "log-104", handlerName = "demoJobHandler", handlerParam = "p",
                executeIndex = 1, beginAt = LocalDateTime.now(), endAt = null, durationMs = null,
                success = false, result = null, triggerSource = "scheduled", triggeredBy = null,
                requestUuid = null, bizRef = null, instanceUuid = null,
            )
        )

        val logId = service.createJobLog(1L, LocalDateTime.now(), "demoJobHandler", "p", 1, "scheduled", null, null)
        service.updateJobLogResultAsync(logId, LocalDateTime.now(), 5, false, "err")
        Mockito.verify(alertPort).onJobFailed(anyAlert())
    }

    @Test
    fun `定义不存在时不炸按 all 处理`() {
        Mockito.`when`(definitionRepository.findByHandlerName("ghost")).thenReturn(null)
        stubInsertReturning(105L)

        val logId = service.createJobLog(1L, LocalDateTime.now(), "ghost", null, 1, "scheduled", null, null)
        assertTrue(logId > 0)
    }
}
