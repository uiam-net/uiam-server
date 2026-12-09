package net.uiam.job.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.job.domain.req.JobTriggerReq
import net.uiam.job.repository.JobDefinitionRepository
import net.uiam.job.repository.JobTriggerRequestRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.LocalDateTime

/**
 * 手动触发服务单测：404/停用 409、param_override 允许且空白视同无覆盖、受信通道。
 *
 * 注：参数断言走「stub 捕获实参」模式——verify + eq(...) 组合在
 * Mockito 5.23 + Kotlin 2.4 非空参数上会抛 "eq(...) must not be null" NPE。
 */
class DefaultJobTriggerServiceTest {

    private val definitionRepository = Mockito.mock(JobDefinitionRepository::class.java)
    private val triggerRequestRepository = Mockito.mock(JobTriggerRequestRepository::class.java)
    private val service = DefaultJobTriggerService(definitionRepository, triggerRequestRepository)

    // Mockito 5 空匹配器兜底（非空参数需占位值）
    private fun anyTime(): LocalDateTime = Mockito.any() ?: LocalDateTime.now()

    private val capturedInserts = mutableListOf<Array<Any?>>()

    private fun row(enabled: Boolean = true) = JobDefinitionRepository.JobDefinitionRow(
        id = 1L, uuid = "uuid-1", displayName = "d", description = null,
        handlerName = "demoJobHandler", kind = "cron", cron = "0 5 * * * ?", intervalMs = null,
        initialDelayMs = null, param = null, retryCount = 0, retryIntervalMs = 1000,
        triggerPolicy = "scheduled", enabled = enabled, logPolicy = "all", bizRef = false,
        domainTag = "demo", nextFireAt = null, createdBy = "seed", updatedBy = null,
        createdAt = LocalDateTime.of(2026, 10, 17, 8, 0), updatedAt = LocalDateTime.of(2026, 10, 17, 8, 0),
    )

    private fun stubInsertReturning(requestRow: JobTriggerRequestRepository.JobTriggerRequestRow) {
        Mockito.`when`(
            triggerRequestRepository.insert(Mockito.anyString(), Mockito.any(), Mockito.anyString(), anyTime())
        ).thenAnswer {
            capturedInserts.add(it.arguments)
            requestRow
        }
    }

    private fun requestRow() = JobTriggerRequestRepository.JobTriggerRequestRow(
        id = 11L, uuid = "req-uuid-1", handlerName = "demoJobHandler", paramOverride = null,
        requestedBy = "admin", requestedAt = LocalDateTime.now(), pickedAt = null,
        status = "pending", failReason = null,
    )

    @Test
    fun `submit 定义不存在时 404`() {
        Mockito.`when`(definitionRepository.findByUuid("nope")).thenReturn(null)
        val e = assertThrows<ProblemException> { service.submit("nope", null, "admin") }
        assertEquals(ErrorCodeEnum.JOB_NOT_FOUND.problemCode, e.code)
    }

    @Test
    fun `submit 停用定义 409 且不落行`() {
        Mockito.`when`(definitionRepository.findByUuid("uuid-1")).thenReturn(row(enabled = false))
        val e = assertThrows<ProblemException> { service.submit("uuid-1", null, "admin") }
        assertEquals(ErrorCodeEnum.JOB_DISABLED.problemCode, e.code)
        Mockito.verifyNoInteractions(triggerRequestRepository)
    }

    @Test
    fun `submit 受理落 pending 行并回执 requestUuid`() {
        Mockito.`when`(definitionRepository.findByUuid("uuid-1")).thenReturn(row())
        stubInsertReturning(requestRow())

        val resp = service.submit("uuid-1", JobTriggerReq(param_override = "  "), "admin")
        assertEquals("req-uuid-1", resp.requestUuid)
        // 空白串视同无覆盖：paramOverride=null；handlerName/请求人透传
        assertEquals(1, capturedInserts.size)
        assertEquals("demoJobHandler", capturedInserts[0][0])
        assertEquals(null, capturedInserts[0][1])
        assertEquals("admin", capturedInserts[0][2])
    }

    @Test
    fun `submitByHandlerName 走 handler_name uk 解析`() {
        Mockito.`when`(definitionRepository.findByHandlerName("demoJobHandler")).thenReturn(row())
        stubInsertReturning(requestRow())

        val resp = service.submitByHandlerName("demoJobHandler", JobTriggerReq(param_override = "7"), "ops")
        assertEquals("req-uuid-1", resp.requestUuid)
        assertNotNull(resp)
        assertEquals(listOf("demoJobHandler", "7", "ops"), capturedInserts[0].take(3).toList())
    }
}
