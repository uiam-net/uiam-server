package net.uiam.core.bridge

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import net.uiam.core.context.RequestContext
import kotlin.test.AfterTest
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * [BridgeSyncContext] 同步上下文标记测试。
 *
 * 锁住 snapshot/restore 语义：
 * - withSource 在 block 内设置标记、退出恢复旧值（支持嵌套）；
 * - block 抛异常时同样在 finally 中恢复，标记不得泄漏。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class BridgeSyncContextTest {

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
    }

    @Test
    fun `withSource sets the marker inside the block and restores the previous value`() {
        assertNull(BridgeSyncContext.currentSourceId())
        BridgeSyncContext.withSource(7L) {
            assertEquals(7L, BridgeSyncContext.currentSourceId())
            BridgeSyncContext.withSource(9L) {
                assertEquals(9L, BridgeSyncContext.currentSourceId())
            }
            assertEquals(7L, BridgeSyncContext.currentSourceId())
        }
        assertNull(BridgeSyncContext.currentSourceId())
    }

    @Test
    fun `withSource restores the marker when the block throws`() {
        assertNull(BridgeSyncContext.currentSourceId())
        assertThrows<IllegalStateException> {
            BridgeSyncContext.withSource(7L) { error("x") }
        }
        assertNull(BridgeSyncContext.currentSourceId())
    }

    @Test
    fun `withSource returns the block result`() {
        val result = BridgeSyncContext.withSource(3L) { "done" }
        assertEquals("done", result)
    }
}
