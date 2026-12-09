package net.uiam.core.context

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.test.assertEquals

/**
 * [UserContext] companion `require*` 助手的错误契约测试（R18 第二波）。
 *
 * 回归保护：上下文缺失原抛裸 IllegalStateException，统一错误出口无映射 → HTTP 500；
 * 换接 `throwError(ErrorCodeEnum, …)` 后调用方可拿到 4xx problem+json
 * （code = 枚举名小写，如 `authentication_failed` / `tenant_context_required`）。
 * 同时锁住成功路径：上下文齐备时助手原值返回。
 *
 * @author UIAM Team
 * @since 2026-12-02
 */
@DisplayName("UserContext require 助手错误契约")
class UserContextRequireHelpersTest {

    @AfterEach
    fun cleanup() {
        UserContext.clear()
    }

    private fun assertProblemCode(expected: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val ex = assertThrows<ProblemException>(block)
        assertEquals(expected.problemCode, ex.code, "业务 code 必须是 ${expected.problemCode}")
        return ex
    }

    // ================================ 缺失上下文 → ProblemException ================================

    @Test
    @DisplayName("缺用户 ID → authentication_failed / 用户未认证")
    fun `missing user id throws authentication_failed`() {
        UserContext.clear()
        val ex = assertProblemCode(ErrorCodeEnum.AUTHENTICATION_FAILED) { UserContext.requireUserId() }
        assertEquals("用户未认证", ex.detail)
    }

    @Test
    @DisplayName("缺租户 ID → tenant_context_required / 租户上下文缺失")
    fun `missing tenant id throws tenant_context_required`() {
        UserContext.clear()
        val ex = assertProblemCode(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED) { UserContext.requireTenantId() }
        assertEquals("租户上下文缺失", ex.detail)
    }

    // ================================ 成功路径不改变 ================================

    @Test
    @DisplayName("上下文齐备时各 require 原值返回")
    fun `helpers return values when context present`() {
        UserContext.set(
            UserContext(
                userId = 3L,
                username = "alice",
                tenantId = 9L,
                tenantCode = "acme",
                token = "tok-1",
            )
        )

        assertEquals(3L, UserContext.requireUserId())
        assertEquals("alice", UserContext.requireUsername())
        assertEquals(9L, UserContext.requireTenantId())
        assertEquals("acme", UserContext.requireTenantCode())
        assertEquals("tok-1", UserContext.requireToken())
    }

    // ================================ 已知死分支（行为不变） ================================

    @Test
    @DisplayName("username/tenantCode/token 字段非空默认空串，空白时仍按现状返回空串（elvis 为死分支）")
    fun `blank string fields keep legacy empty-string behavior`() {
        UserContext.clear()

        // 行为锁定：username/tenantCode/token 是非空 String（默认 ""），elvis 分支不可达，
        // 空白上下文下沿用既有返回空串行为，不抛异常（若改为 blank 即抛属于行为变更，另行立项）。
        assertEquals("", UserContext.requireUsername())
        assertEquals("", UserContext.requireTenantCode())
        assertEquals("", UserContext.requireToken())
    }
}
