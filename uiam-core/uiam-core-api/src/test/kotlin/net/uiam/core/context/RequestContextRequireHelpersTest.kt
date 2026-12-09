package net.uiam.core.context

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.BatchSetTenantConfigReq
import net.uiam.core.domain.req.TenantConfigSetReq
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.test.assertEquals

/**
 * [RequestContext.require*] 助手与 [BatchSetTenantConfigReq] 的错误契约测试（R18 第二波）。
 *
 * 回归保护：上下文缺失原抛裸 IllegalStateException，统一错误出口无映射 → HTTP 500；
 * 换接 `throwError(ErrorCodeEnum, …)` 后调用方可拿到 4xx problem+json（code = 枚举名小写）。
 * 同时锁住成功路径：上下文齐备时助手原值返回，不抛任何异常。
 *
 * @author UIAM Team
 * @since 2026-12-02
 */
@DisplayName("RequestContext require 助手错误契约")
class RequestContextRequireHelpersTest {

    @AfterEach
    fun cleanup() {
        RequestContext.clear()
    }

    private fun assertProblemCode(expected: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val ex = assertThrows<ProblemException>(block)
        assertEquals(expected.problemCode, ex.code, "业务 code 必须是 ${expected.problemCode}")
        return ex
    }

    // ================================ 缺失上下文 → ProblemException ================================

    @Test
    @DisplayName("缺租户 ID → tenant_context_required")
    fun `missing tenant id throws tenant_context_required`() {
        RequestContext.clear()
        assertProblemCode(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED) { RequestContext.requireTenantId() }
    }

    @Test
    @DisplayName("缺租户编码（空白）→ tenant_context_required")
    fun `blank tenant code throws tenant_context_required`() {
        RequestContext.clear()
        assertProblemCode(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED) { RequestContext.requireTenantCode() }
    }

    @Test
    @DisplayName("缺空间上下文 → invalid_parameter")
    fun `missing space id throws invalid_parameter`() {
        RequestContext.clear()
        assertProblemCode(ErrorCodeEnum.INVALID_PARAMETER) { RequestContext.requireSpaceId() }
    }

    @Test
    @DisplayName("缺用户 ID → authentication_failed")
    fun `missing user id throws authentication_failed`() {
        RequestContext.clear()
        assertProblemCode(ErrorCodeEnum.AUTHENTICATION_FAILED) { RequestContext.requireUserId() }
    }

    @Test
    @DisplayName("缺用户名（空白）→ authentication_failed")
    fun `blank username throws authentication_failed`() {
        RequestContext.clear()
        assertProblemCode(ErrorCodeEnum.AUTHENTICATION_FAILED) { RequestContext.requireUsername() }
    }

    @Test
    @DisplayName("非系统管理员 → access_denied")
    fun `non system admin throws access_denied`() {
        RequestContext.setTenant(100L, "acme")
        RequestContext.setUser(1L, "alice")
        assertProblemCode(ErrorCodeEnum.ACCESS_DENIED) { RequestContext.requireSystemAdmin() }
    }

    @Test
    @DisplayName("非系统租户 → access_denied")
    fun `non system tenant throws access_denied`() {
        RequestContext.setTenant(100L, "acme")
        assertProblemCode(ErrorCodeEnum.ACCESS_DENIED) { RequestContext.requireSystemTenant() }
    }

    // ================================ 文案（面向调用方的中性文案） ================================

    @Test
    @DisplayName("detail 是中性文案，不泄露内部 filter 装配诊断")
    fun `detail is caller facing neutral text`() {
        RequestContext.clear()
        val ex = assertProblemCode(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED) { RequestContext.requireTenantId() }
        assertEquals("租户上下文缺失", ex.detail)
    }

    @Test
    @DisplayName("空间上下文 detail 提示 X-Space-Id Header")
    fun `space detail mentions x space id header`() {
        RequestContext.clear()
        val ex = assertProblemCode(ErrorCodeEnum.INVALID_PARAMETER) { RequestContext.requireSpaceId() }
        assertEquals("空间上下文未设置，请提供 X-Space-Id Header", ex.detail)
    }

    // ================================ 成功路径不改变 ================================

    @Test
    @DisplayName("上下文齐备时各 require 原值返回")
    fun `helpers return values when context present`() {
        RequestContext.setTenant(9L, "acme")
        RequestContext.setSpaceId(77L)
        RequestContext.setUser(3L, "alice")

        assertEquals(9L, RequestContext.requireTenantId())
        assertEquals("acme", RequestContext.requireTenantCode())
        assertEquals(77L, RequestContext.requireSpaceId())
        assertEquals(3L, RequestContext.requireUserId())
        assertEquals("alice", RequestContext.requireUsername())
    }

    @Test
    @DisplayName("系统管理员 / 系统租户上下文下守卫通过")
    fun `system guards pass in system tenant`() {
        RequestContext.setTenant(0L, RequestContext.SYSTEM_TENANT_CODE)
        RequestContext.setUser(1L, "root")

        RequestContext.requireSystemAdmin()
        RequestContext.requireSystemTenant()
    }

    // ================================ BatchSetTenantConfigReq 请求校验 ================================

    @Test
    @DisplayName("批量配置列表为空 → validation_error")
    fun `empty configs batch throws validation_error`() {
        val ex = assertProblemCode(ErrorCodeEnum.VALIDATION_ERROR) {
            BatchSetTenantConfigReq(configs = emptyList())
        }
        assertEquals("配置列表不能为空", ex.detail)
    }

    @Test
    @DisplayName("批量配置超过 100 条 → validation_error")
    fun `oversized configs batch throws validation_error`() {
        val configs = (1..101).map { TenantConfigSetReq(key = "k$it", value = "v") }
        val ex = assertProblemCode(ErrorCodeEnum.VALIDATION_ERROR) {
            BatchSetTenantConfigReq(configs = configs)
        }
        assertEquals("批量配置数量不能超过100", ex.detail)
    }

    @Test
    @DisplayName("合法批量配置正常构造")
    fun `valid batch constructs`() {
        val req = BatchSetTenantConfigReq(configs = listOf(TenantConfigSetReq(key = "k", value = "v")))
        assertEquals(1, req.configs.size)
    }
}
