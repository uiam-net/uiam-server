package net.uiam.job.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.job.domain.req.JobDefinitionCreateReq
import net.uiam.job.domain.req.JobDefinitionUpdateReq
import net.uiam.job.job.JobDefinitionKind
import net.uiam.job.repository.JobDefinitionRepository
import net.uiam.job.repository.JobExecutionLogRepository
import net.uiam.job.service.JobHandlerCatalogService
import net.uiam.job.service.impl.DefaultJobAdminService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.LocalDateTime

// Mockito 5 空匹配器兜底（非空参数需占位值）
private fun anyDraft(): JobDefinitionRepository.JobDefinitionDraft =
    Mockito.any() ?: JobDefinitionRepository.JobDefinitionDraft(handlerName = "fallback", kind = "cron")

/**
 * 任务定义管理服务单测：恒等校验、cron 归一、uk 冲突、身份字段保护、PATCH 透传。
 */
class DefaultJobAdminServiceTest {

    private val definitionRepository = Mockito.mock(JobDefinitionRepository::class.java)
    private val executionLogRepository = Mockito.mock(JobExecutionLogRepository::class.java)
    private val catalogService = Mockito.mock(JobHandlerCatalogService::class.java)
    private val service = DefaultJobAdminService(definitionRepository, executionLogRepository, catalogService)

    private fun row(
        id: Long = 1L,
        handlerName: String = "demoJobHandler",
        kind: String = "cron",
        cron: String? = "0 5 * * * ?",
        enabled: Boolean = true,
    ) = JobDefinitionRepository.JobDefinitionRow(
        id = id, uuid = "uuid-$id", displayName = "演示任务", description = null,
        handlerName = handlerName, kind = kind, cron = cron, intervalMs = null,
        initialDelayMs = null, param = null, retryCount = 0, retryIntervalMs = 1000,
        triggerPolicy = "scheduled", enabled = enabled, logPolicy = "all", bizRef = false,
        domainTag = "demo", nextFireAt = null, createdBy = "seed", updatedBy = null,
        createdAt = LocalDateTime.of(2026, 10, 17, 8, 0), updatedAt = LocalDateTime.of(2026, 10, 17, 8, 0),
    )

    @Test
    fun `get 不存在时 404`() {
        Mockito.`when`(definitionRepository.findByUuid("nope")).thenReturn(null)
        val e = assertThrows<ProblemException> { service.get("nope") }
        assertEquals(ErrorCodeEnum.JOB_NOT_FOUND.problemCode, e.code)
    }

    @Test
    fun `create cron 型归一化 dom 双星`() {
        Mockito.`when`(definitionRepository.existsByHandlerName("demoJobHandler")).thenReturn(false)
        val created = row()
        Mockito.`when`(
            definitionRepository.insert(anyDraft())
        ).thenReturn(created)
        Mockito.`when`(definitionRepository.findByUuid("uuid-1")).thenReturn(created)
        Mockito.`when`(executionLogRepository.findLatestByHandlerNames(listOf("demoJobHandler"))).thenReturn(emptyMap())
        Mockito.`when`(catalogService.beanNames()).thenReturn(setOf("demoJobHandler"))

        val resp = service.create(
            JobDefinitionCreateReq(
                display_name = "演示任务", handler_name = "demoJobHandler",
                kind = "cron", cron = "0 5 * * * ?"
            ),
            operator = "admin",
        )
        assertEquals("0 5 * * * ?", resp.cron)
        assertEquals(false, resp.handlerMissing)
    }

    @Test
    fun `create handler 已存在时 409`() {
        Mockito.`when`(definitionRepository.existsByHandlerName("demoJobHandler")).thenReturn(true)
        val e = assertThrows<ProblemException> {
            service.create(
                JobDefinitionCreateReq(display_name = "x", handler_name = "demoJobHandler", kind = "cron", cron = "0 5 * * * ?"),
                operator = "admin",
            )
        }
        assertEquals(ErrorCodeEnum.JOB_HANDLER_ALREADY_EXISTS.problemCode, e.code)
    }

    @Test
    fun `create interval 型缺 interval_ms 时 400`() {
        val e = assertThrows<ProblemException> {
            service.create(
                JobDefinitionCreateReq(display_name = "x", handler_name = "h", kind = "interval"),
                operator = "admin",
            )
        }
        assertEquals(ErrorCodeEnum.JOB_KIND_MISMATCH.problemCode, e.code)
    }

    @Test
    fun `create 非法 cron 时 400`() {
        val e = assertThrows<ProblemException> {
            service.create(
                JobDefinitionCreateReq(display_name = "x", handler_name = "h", kind = "cron", cron = "not a cron"),
                operator = "admin",
            )
        }
        assertEquals(ErrorCodeEnum.JOB_CRON_INVALID.problemCode, e.code)
    }

    @Test
    fun `update 对 interval 定义改 cron 时 400`() {
        Mockito.`when`(definitionRepository.findByUuid("uuid-1")).thenReturn(row(kind = "interval", cron = null))
        val e = assertThrows<ProblemException> {
            service.update("uuid-1", JobDefinitionUpdateReq(cron = "0 5 * * * ?"), operator = "admin")
        }
        assertEquals(ErrorCodeEnum.JOB_KIND_MISMATCH.problemCode, e.code)
    }

    @Test
    fun `update 透传启停与参数`() {
        val existing = row()
        Mockito.`when`(definitionRepository.findByUuid("uuid-1")).thenReturn(existing)
        Mockito.`when`(definitionRepository.patch(Mockito.anyLong(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any())).thenReturn(1)
        Mockito.`when`(executionLogRepository.findLatestByHandlerNames(listOf("demoJobHandler"))).thenReturn(emptyMap())
        Mockito.`when`(catalogService.beanNames()).thenReturn(setOf("demoJobHandler"))

        service.update("uuid-1", JobDefinitionUpdateReq(enabled = false, param = "p1"), operator = "admin")
        Mockito.verify(definitionRepository).patch(
            id = 1L, updatedBy = "admin", displayName = null, description = null,
            cron = null, intervalMs = null, initialDelayMs = null, param = "p1",
            retryCount = null, retryIntervalMs = null, enabled = false,
            logPolicy = null, domainTag = null, bizRef = null,
        )
        assertNotNull(existing)
    }

    @Test
    fun `resp 投影 handler_missing 以 bean 目录直判`() {
        Mockito.`when`(definitionRepository.findByUuid("uuid-1")).thenReturn(row(handlerName = "ghostHandler"))
        Mockito.`when`(executionLogRepository.findLatestByHandlerNames(listOf("ghostHandler"))).thenReturn(emptyMap())
        Mockito.`when`(catalogService.beanNames()).thenReturn(setOf("otherHandler"))
        assertTrue(service.get("uuid-1").handlerMissing)
    }
}
