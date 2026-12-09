package net.uiam.core.context

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import net.uiam.core.context.RequestContext.KEY_BYPASS_TENANT_FILTER
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * [RequestContext] bypass API 与 [runAsSystem] / [runWithoutTenantFilter] 扩展函数测试。
 *
 * 核心回归保护：**ThreadLocal 必须在 finally 中恢复**，否则跨请求泄漏是
 * AGENTS.md 硬规则的最大威胁——上一个请求的 tenant 残留到下一个请求，
 * 直接破坏隔离边界。
 *
 * @author UIAM Team
 */
@DisplayName("RequestContext bypass 与执行块")
class TenantContextExtensionsTest {

    @AfterEach
    fun cleanup() {
        RequestContext.clear()
    }

    @Nested
    @DisplayName("isTenantFilterBypassed")
    inner class IsBypassed {

        @Test
        fun `无 RequestContext 时视为 bypass（bootstrap 场景豁免）`() {
            RequestContext.clear()
            assertTrue(RequestContext.isTenantFilterBypassed())
        }

        @Test
        fun `普通租户上下文不 bypass`() {
            RequestContext.setTenant(100L, "acme")
            assertFalse(RequestContext.isTenantFilterBypassed())
        }

        @Test
        fun `系统租户上下文 bypass`() {
            RequestContext.setTenant(0L, RequestContext.SYSTEM_TENANT_CODE)
            assertTrue(RequestContext.isTenantFilterBypassed())
        }

        @Test
        fun `设置了 bypass 标志则 bypass`() {
            RequestContext.setTenant(100L, "acme")
            RequestContext.setAttribute(KEY_BYPASS_TENANT_FILTER, true)
            assertTrue(RequestContext.isTenantFilterBypassed())
        }

        @Test
        fun `bypass 标志为 false 不触发 bypass`() {
            RequestContext.setTenant(100L, "acme")
            RequestContext.setAttribute(KEY_BYPASS_TENANT_FILTER, false)
            assertFalse(RequestContext.isTenantFilterBypassed())
        }
    }

    @Nested
    @DisplayName("runAsSystem")
    inner class RunAsSystem {

        @Test
        fun `执行期间进入系统租户上下文`() {
            RequestContext.setTenant(100L, "acme")
            runAsSystem(tenantId = 0L) {
                assertEquals(RequestContext.SYSTEM_TENANT_CODE, RequestContext.getTenantCode())
                assertEquals(0L, RequestContext.getTenantId())
                assertTrue(RequestContext.isTenantFilterBypassed())
            }
        }

        @Test
        fun `执行结束后恢复原上下文`() {
            RequestContext.setTenant(100L, "acme")
            RequestContext.setUser(42L, "alice")

            runAsSystem(tenantId = 0L) {
                // 在系统上下文里做事
            }

            // 恢复原状
            assertEquals(100L, RequestContext.getTenantId())
            assertEquals("acme", RequestContext.getTenantCode())
            assertEquals(42L, RequestContext.getUserId())
            assertEquals("alice", RequestContext.getUsername())
            assertFalse(RequestContext.isTenantFilterBypassed())
        }

        @Test
        fun `块内抛异常时仍然恢复原上下文`() {
            RequestContext.setTenant(100L, "acme")

            assertThrows<IllegalStateException> {
                runAsSystem(tenantId = 0L) {
                    throw IllegalStateException("boom")
                }
            }

            assertEquals(100L, RequestContext.getTenantId())
            assertEquals("acme", RequestContext.getTenantCode())
        }

        @Test
        fun `不传 tenantId 时保留原 tenantId`() {
            RequestContext.setTenant(100L, "acme")

            runAsSystem {
                // tenantCode 变 system，但 tenantId 保留 100
                assertEquals(RequestContext.SYSTEM_TENANT_CODE, RequestContext.getTenantCode())
                assertEquals(100L, RequestContext.getTenantId())
            }

            assertEquals("acme", RequestContext.getTenantCode())
            assertEquals(100L, RequestContext.getTenantId())
        }

        @Test
        fun `返回块的返回值`() {
            val result = runAsSystem { 42 }
            assertEquals(42, result)
        }

        @Test
        fun `嵌套调用：内层结束后回到外层的系统状态`() {
            RequestContext.setTenant(100L, "acme")

            runAsSystem(tenantId = 0L) {
                // 外层：系统上下文
                assertEquals(RequestContext.SYSTEM_TENANT_CODE, RequestContext.getTenantCode())

                runAsSystem(tenantId = 1L) {
                    // 内层：还是系统上下文，但 tenantId 变了
                    assertEquals(RequestContext.SYSTEM_TENANT_CODE, RequestContext.getTenantCode())
                    assertEquals(1L, RequestContext.getTenantId())
                }

                // 内层结束后回到外层状态
                assertEquals(0L, RequestContext.getTenantId())
                assertEquals(RequestContext.SYSTEM_TENANT_CODE, RequestContext.getTenantCode())
            }

            // 外层结束后回到原状
            assertEquals("acme", RequestContext.getTenantCode())
            assertEquals(100L, RequestContext.getTenantId())
        }
    }

    @Nested
    @DisplayName("runWithoutTenantFilter")
    inner class RunWithoutTenantFilter {

        @Test
        fun `执行期间设置 bypass 标志，不改变 tenant 身份`() {
            RequestContext.setTenant(100L, "acme")

            runWithoutTenantFilter {
                // tenant 身份不变
                assertEquals(100L, RequestContext.getTenantId())
                assertEquals("acme", RequestContext.getTenantCode())
                // 但 bypass 生效
                assertTrue(RequestContext.isTenantFilterBypassed())
            }
        }

        @Test
        fun `执行结束后移除 bypass 标志，恢复原状`() {
            RequestContext.setTenant(100L, "acme")

            runWithoutTenantFilter { /* noop */ }

            assertFalse(RequestContext.isTenantFilterBypassed())
            assertEquals(100L, RequestContext.getTenantId())
            assertEquals("acme", RequestContext.getTenantCode())
            assertFalse(RequestContext.hasAttribute(KEY_BYPASS_TENANT_FILTER))
        }

        @Test
        fun `块内抛异常时仍然移除 bypass 标志`() {
            RequestContext.setTenant(100L, "acme")

            assertThrows<RuntimeException> {
                runWithoutTenantFilter {
                    throw RuntimeException("boom")
                }
            }

            assertFalse(RequestContext.isTenantFilterBypassed())
            assertFalse(RequestContext.hasAttribute(KEY_BYPASS_TENANT_FILTER))
        }

        @Test
        fun `嵌套调用结束后回到外层状态`() {
            RequestContext.setTenant(100L, "acme")

            runWithoutTenantFilter {
                assertTrue(RequestContext.isTenantFilterBypassed())

                runWithoutTenantFilter {
                    assertTrue(RequestContext.isTenantFilterBypassed())
                }

                // 内层结束后，外层的 bypass 应仍然生效
                assertTrue(RequestContext.isTenantFilterBypassed())
            }

            // 外层结束后彻底清除
            assertFalse(RequestContext.isTenantFilterBypassed())
        }

        @Test
        fun `返回块的返回值`() {
            RequestContext.setTenant(100L, "acme")
            val result = runWithoutTenantFilter { "done" }
            assertEquals("done", result)
        }
    }

    @Nested
    @DisplayName("与 RequestContext.clear 的交互")
    inner class ClearInteraction {

        @Test
        fun `无 RequestContext 时调用 getSnapshot 不会 crash（返回空 Context）`() {
            RequestContext.clear()
            // 不抛异常即通过——这是 bootstrap 路径必须支持的
            val snapshot = RequestContext.getSnapshot()
            assertNull(snapshot.tenantId)
        }

        @Test
        fun `无 RequestContext 时 runAsSystem 仍能工作`() {
            RequestContext.clear()

            runAsSystem(tenantId = 0L) {
                assertEquals(RequestContext.SYSTEM_TENANT_CODE, RequestContext.getTenantCode())
                assertEquals(0L, RequestContext.getTenantId())
            }

            // 恢复到一个"空" Context（tenantId=null, tenantCode=""）
            // 这是符合预期的：原来就没有上下文
            assertNull(RequestContext.getTenantId())
        }
    }
}
