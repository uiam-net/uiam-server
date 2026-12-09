package net.uiam.job.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.repository.TenantRepository
import net.uiam.job.alert.JobFailureAlertPort
import net.uiam.job.domain.req.InstanceExecutionUpdate
import net.uiam.job.job.JobInstanceLifecyclePort
import net.uiam.job.repository.JobInstanceRepository
import net.uiam.job.service.JobInstanceLifecycleRegistry
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.LocalDateTime

// Mockito 5 空匹配器兜底（非空参数需占位值）
private fun anyTime(): java.time.LocalDateTime = Mockito.any() ?: java.time.LocalDateTime.now()

/**
 * 实例服务单测：终态守卫、failed 转移告警、claimPending CAS、生命周期路由。
 */
class DefaultJobInstanceServiceTest {

    private val instanceRepository = Mockito.mock(JobInstanceRepository::class.java)
    private val tenantRepository = Mockito.mock(TenantRepository::class.java)
    private val alertPort = Mockito.mock(JobFailureAlertPort::class.java)
    private val lifecyclePort = Mockito.mock(JobInstanceLifecyclePort::class.java)
    private val registry: JobInstanceLifecycleRegistry

    // registry 按构造时的 kind() 快照注册——桩必须先于构造打（init 块按声明序执行）
    init {
        Mockito.`when`(lifecyclePort.kind()).thenReturn("demo_kind")
        registry = JobInstanceLifecycleRegistry(listOf(lifecyclePort))
    }

    private val service = DefaultJobInstanceService(instanceRepository, registry, tenantRepository, alertPort)

    private val capturedPatches = mutableListOf<Array<Any?>>()

    // Mockito 5 空匹配器兜底（非空参数需占位值）
    private fun anyTime(): LocalDateTime = Mockito.any() ?: LocalDateTime.now()

    private fun anyAlert(): net.uiam.job.alert.JobFailureAlert =
        Mockito.any() ?: net.uiam.job.alert.JobFailureAlert(
            instanceUuid = null, kind = null, handlerName = "fallback", tenantId = null, message = "x",
        )

    init {
        Mockito.`when`(
            instanceRepository.patchExecution(Mockito.anyLong(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any(), Mockito.any())
        ).thenAnswer {
            capturedPatches.add(it.arguments)
            1
        }
    }

    private fun row(status: String = "pending", kind: String = "demo_kind") =
        JobInstanceRepository.JobInstanceRow(
            id = 1L, uuid = "inst-1", kind = kind, handlerName = "demoJobHandler",
            definitionUuid = null, status = status, domainStatus = null, progress = null,
            message = null, idemKey = "k1", bizRef = null, triggerSource = "api",
            beginAt = null, endAt = null, tenantId = null, createdBy = "ops",
            createdAt = LocalDateTime.of(2026, 10, 17, 8, 0), updatedAt = LocalDateTime.of(2026, 10, 17, 8, 0),
        )

    @Test
    fun `终态实例再改状态 400`() {
        Mockito.`when`(instanceRepository.findByUuid("inst-1")).thenReturn(row(status = "succeeded"))
        val e = assertThrows<ProblemException> {
            service.updateExecution("inst-1", InstanceExecutionUpdate(status = "running"))
        }
        assertEquals(ErrorCodeEnum.JOB_INSTANCE_TERMINAL.problemCode, e.code)
    }

    @Test
    fun `failed 转移触发告警且终态盖 end_at`() {
        Mockito.`when`(instanceRepository.findByUuid("inst-1")).thenReturn(row(status = "running"))

        service.updateExecution("inst-1", InstanceExecutionUpdate(status = "failed", message = "boom"))

        assertEquals(1, capturedPatches.size)
        assertEquals(1L, capturedPatches[0][0])
        assertEquals("failed", capturedPatches[0][1])
        assertEquals("boom", capturedPatches[0][4])
        org.junit.jupiter.api.Assertions.assertNotNull(capturedPatches[0][6], "终态应盖 end_at")
        Mockito.verify(alertPort).onJobFailed(anyAlert())
    }

    @Test
    fun `非 failed 转移不触发告警`() {
        Mockito.`when`(instanceRepository.findByUuid("inst-1")).thenReturn(row(status = "running"))
        service.updateExecution("inst-1", InstanceExecutionUpdate(status = "succeeded"))
        Mockito.verifyNoInteractions(alertPort)
    }

    @Test
    fun `claimPending 空种类 400`() {
        val e = assertThrows<ProblemException> { service.claimPending(emptyList()) }
        assertEquals(ErrorCodeEnum.JOB_CLAIM_KINDS_EMPTY.problemCode, e.code)
    }

    @Test
    fun `claimPending CAS 失败返回 null`() {
        Mockito.`when`(instanceRepository.findPendingByKinds(listOf("demo_kind"), 10)).thenReturn(listOf(row()))
        Mockito.`when`(instanceRepository.claimCas(Mockito.anyLong(), anyTime())).thenReturn(0)

        assertNull(service.claimPending(listOf("demo_kind")))
    }

    @Test
    fun `claimPending 认领成功回读`() {
        val claimed = row(status = "running")
        Mockito.`when`(instanceRepository.findPendingByKinds(listOf("demo_kind"), 10)).thenReturn(listOf(row()))
        Mockito.`when`(instanceRepository.claimCas(Mockito.anyLong(), anyTime())).thenReturn(1)
        Mockito.`when`(instanceRepository.findById(1L)).thenReturn(claimed)

        assertEquals("inst-1", service.claimPending(listOf("demo_kind"))?.uuid)
    }

    @Test
    fun `cancel 路由 kind 适配器`() {
        Mockito.`when`(instanceRepository.findByUuid("inst-1")).thenReturn(row())

        service.cancel("inst-1", "admin")
        Mockito.verify(lifecyclePort).cancel("inst-1", "admin")
    }

    @Test
    fun `无适配器的 kind 400`() {
        Mockito.`when`(instanceRepository.findByUuid("inst-1")).thenReturn(row(kind = "other_kind"))
        val e = assertThrows<ProblemException> { service.pause("inst-1", "admin") }
        assertEquals(ErrorCodeEnum.JOB_LIFECYCLE_UNSUPPORTED.problemCode, e.code)
    }

    @Test
    fun `同 kind 双适配器注册 fail-fast`() {
        val another = Mockito.mock(JobInstanceLifecyclePort::class.java)
        Mockito.`when`(another.kind()).thenReturn("demo_kind")
        assertThrows<IllegalStateException> { JobInstanceLifecycleRegistry(listOf(lifecyclePort, another)) }
    }
}
