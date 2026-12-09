package net.uiam.authn.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.service.IScopeAdminService
import net.uiam.core.context.UserContext
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.test.assertEquals

/**
 * [ScopeController] 详情查询的资源缺失契约（R18 控制器裸异常换接）。
 *
 * scope 查不到 → `resource_not_found`（404 problem+json）。回归保护：此前抛裸
 * IllegalArgumentException，统一错误出口无映射，落入 500 `internal`。
 */
@DisplayName("ScopeController - scope 不存在")
class ScopeControllerNotFoundTest {

    private val scopeAdminService = mock(IScopeAdminService::class.java)

    private val controller = ScopeController(scopeAdminService)

    @BeforeEach
    fun loginAsTenantAdmin() {
        UserContext.set(UserContext(tenantId = TENANT_ID))
    }

    @AfterEach
    fun cleanup() {
        UserContext.clear()
    }

    @Test
    fun `详情在 scope 不存在时以 resource_not_found 拒绝`() {
        `when`(scopeAdminService.get(TENANT_ID, SCOPE_UUID)).thenReturn(null)

        val ex = assertThrows<ProblemException> { controller.get(SCOPE_UUID) }
        assertEquals("resource_not_found", ex.code)
    }

    private companion object {
        private const val TENANT_ID = 10L
        private const val SCOPE_UUID = "scope-uuid"
    }
}
