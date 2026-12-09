package net.uiam.core.statemachine

import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import net.uiam.core.domain.enums.TenantStatusEnum
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * 租户状态机测试
 *
 * 测试租户状态转换逻辑：
 * - 状态转换规则
 * - 非法转换拒绝
 * - 错误消息生成
 *
 * @author UIAM Team
 */
@DisplayName("租户状态机测试")
class TenantStateMachineTest {

    private lateinit var stateMachine: TenantStateMachine

    @BeforeEach
    fun setup() {
        stateMachine = TenantStateMachine()
    }

    @Test
    @DisplayName("ACTIVE 可以转换为 SUSPENDED")
    fun testActiveToSuspended() {
        val canTransition = stateMachine.canTransitionTo(
            TenantStatusEnum.ACTIVE,
            TenantStatusEnum.SUSPENDED
        )

        assertTrue(canTransition)
    }

    @Test
    @DisplayName("ACTIVE 可以转换为 EXPIRED")
    fun testActiveToExpired() {
        val canTransition = stateMachine.canTransitionTo(
            TenantStatusEnum.ACTIVE,
            TenantStatusEnum.EXPIRED
        )

        assertTrue(canTransition)
    }

    @Test
    @DisplayName("SUSPENDED 可以转换为 ACTIVE")
    fun testSuspendedToActive() {
        val canTransition = stateMachine.canTransitionTo(
            TenantStatusEnum.SUSPENDED,
            TenantStatusEnum.ACTIVE
        )

        assertTrue(canTransition)
    }

    @Test
    @DisplayName("EXPIRED 不能转换为 ACTIVE")
    fun testExpiredCannotToActive() {
        val canTransition = stateMachine.canTransitionTo(
            TenantStatusEnum.EXPIRED,
            TenantStatusEnum.ACTIVE
        )

        assertFalse(canTransition)
    }

    @Test
    @DisplayName("相同状态允许转换")
    fun testSameStateAllowed() {
        val canTransition = stateMachine.canTransitionTo(
            TenantStatusEnum.ACTIVE,
            TenantStatusEnum.ACTIVE
        )

        assertTrue(canTransition)
    }

    @Test
    @DisplayName("状态转换成功")
    fun testTransitionSuccess() {
        val newStatus = stateMachine.transitionTo(
            TenantStatusEnum.ACTIVE,
            TenantStatusEnum.SUSPENDED
        )

        assertEquals(TenantStatusEnum.SUSPENDED, newStatus)
    }

    @Test
    @DisplayName("非法状态转换抛出异常")
    fun testIllegalTransitionThrowsException() {
        try {
            stateMachine.transitionTo(
                TenantStatusEnum.EXPIRED,
                TenantStatusEnum.ACTIVE
            )
            assertTrue(false, "应该抛出异常")
        } catch (e: IllegalStateException) {
            assertTrue(e.message?.contains("Cannot transition") ?: false)
        }
    }

    @Test
    @DisplayName("获取允许的转换")
    fun testGetAllowedTransitions() {
        val allowed = stateMachine.getAllowedTransitions(
            TenantStatusEnum.ACTIVE
        )

        assertEquals(2, allowed.size)
        assertTrue(TenantStatusEnum.SUSPENDED in allowed)
        assertTrue(TenantStatusEnum.EXPIRED in allowed)
    }

    @Test
    @DisplayName("检查是否可以激活")
    fun testCanActivate() {
        assertTrue(stateMachine.canActivate(TenantStatusEnum.SUSPENDED))
        assertFalse(stateMachine.canActivate(TenantStatusEnum.EXPIRED))
    }

    @Test
    @DisplayName("检查是否可以暂停")
    fun testCanSuspend() {
        assertTrue(stateMachine.canSuspend(TenantStatusEnum.ACTIVE))
        assertFalse(stateMachine.canSuspend(TenantStatusEnum.EXPIRED))
    }
}
