package net.uiam.core.bridge

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.repository.IdentitySourceBindingRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.test.AfterTest
import kotlin.test.assertEquals

/**
 * [SourceManagedGuard] 源端托管只读锁测试。
 *
 * 锁住四条短路规则（任一命中即放行）：
 * 1. 同步上下文内（BridgeSyncContext.currentSourceId() != null）——同步管线自己写托管对象；
 * 2. internalIds 为空——无可保护对象；
 * 3. RequestContext 无租户上下文——系统任务路径；
 * 4. 托管绑定查询为空——对象未被源端托管。
 * 其余情况抛 `source_managed_readonly`（409）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class SourceManagedGuardTest {

    private val repo = mock(IdentitySourceBindingRepository::class.java)
    private val guard: ISourceManagedGuard = SourceManagedGuard(repo)

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
    }

    @Test
    fun `managed binding outside sync context throws 409 source_managed_readonly`() {
        RequestContext.setTenant(1L, "t")
        `when`(repo.findManagedInternalIds(1L, BridgeEntityType.USER, listOf(10L))).thenReturn(setOf(10L))

        val ex = assertThrows<ProblemException> {
            guard.assertWritable(BridgeEntityType.USER, listOf(10L))
        }
        assertEquals("source_managed_readonly", ex.code)
    }

    @Test
    fun `sync context bypasses the lock`() {
        RequestContext.setTenant(1L, "t")
        `when`(repo.findManagedInternalIds(1L, BridgeEntityType.USER, listOf(10L))).thenReturn(setOf(10L))

        BridgeSyncContext.withSource(5L) {
            guard.assertWritable(BridgeEntityType.USER, listOf(10L))
        }
        verify(repo, never()).findManagedInternalIds(1L, BridgeEntityType.USER, listOf(10L))
    }

    @Test
    fun `claimed binding is writable`() {
        RequestContext.setTenant(1L, "t")
        `when`(repo.findManagedInternalIds(1L, BridgeEntityType.USER, listOf(10L))).thenReturn(emptySet())

        guard.assertWritable(BridgeEntityType.USER, listOf(10L))
    }

    @Test
    fun `empty ids and missing tenant context are no-ops`() {
        RequestContext.setTenant(1L, "t")
        guard.assertWritable(BridgeEntityType.USER, emptyList())
        verify(repo, never()).findManagedInternalIds(1L, BridgeEntityType.USER, emptyList())

        RequestContext.clear()
        guard.assertWritable(BridgeEntityType.USER, listOf(10L))
        verify(repo, never()).findManagedInternalIds(1L, BridgeEntityType.USER, listOf(10L))
    }

    @Test
    fun `sourceManagedInternalIds returns managed ids within tenant context`() {
        RequestContext.setTenant(1L, "t")
        `when`(repo.findManagedInternalIds(1L, BridgeEntityType.ROLE, listOf(30L, 40L)))
            .thenReturn(setOf(30L))

        assertEquals(setOf(30L), guard.sourceManagedInternalIds(BridgeEntityType.ROLE, listOf(30L, 40L)))
    }

    @Test
    fun `sourceManagedInternalIds without tenant context returns empty`() {
        RequestContext.clear()
        assertEquals(emptySet(), guard.sourceManagedInternalIds(BridgeEntityType.USER, listOf(10L)))
        verify(repo, never()).findManagedInternalIds(1L, BridgeEntityType.USER, listOf(10L))
    }
}
