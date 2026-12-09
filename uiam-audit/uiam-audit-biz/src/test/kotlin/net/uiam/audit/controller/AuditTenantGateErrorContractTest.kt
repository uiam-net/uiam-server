package net.uiam.audit.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.verifyNoInteractions
import org.springframework.security.authentication.TestingAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import net.uiam.audit.controller.system.AuditLogController
import net.uiam.audit.domain.req.AuditNaturalQueryReq
import net.uiam.audit.domain.query.FindRecentByUserIdQuery
import net.uiam.audit.domain.req.IdentityNaturalQueryReq
import net.uiam.audit.service.AuditIdentifierResolver
import net.uiam.audit.service.AuditLogViewAssembler
import net.uiam.audit.service.IAuditLogService
import net.uiam.audit.service.impl.AuditNaturalQueryService
import net.uiam.audit.service.impl.IdentityNaturalQueryService
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 审计域控制器租户闸业务出口契约（R18）。
 *
 * 非系统管理员的请求上下文缺少租户代码时，租户闸原先抛裸 `IllegalStateException`
 * （统一错误出口下落 500 `internal`），换接 `throwError` 后必须出
 * `tenant_context_required`（401 problem+json），且在触达任何服务之前拒绝。
 */
class AuditTenantGateErrorContractTest {

    private val auditLogService = mock(IAuditLogService::class.java)
    private val auditLogViewAssembler = mock(AuditLogViewAssembler::class.java)
    private val identifierResolver = mock(AuditIdentifierResolver::class.java)
    private val auditNaturalQueryService = mock(AuditNaturalQueryService::class.java)
    private val identityNaturalQueryService = mock(IdentityNaturalQueryService::class.java)

    private val auditLogController = AuditLogController(auditLogService, auditLogViewAssembler, identifierResolver)
    private val auditNaturalQueryController = AuditNaturalQueryController(auditNaturalQueryService)
    private val identityNaturalQueryController = IdentityNaturalQueryController(identityNaturalQueryService)

    @BeforeEach
    fun setUp() {
        SecurityContextHolder.clearContext()
        RequestContext.clear()
        // 非系统管理员（无 system_admin 角色）——租户闸生效
        SecurityContextHolder.getContext().authentication =
            TestingAuthenticationToken("u-42", "n/a", "ROLE_tenant_user").apply { isAuthenticated = true }
    }

    @AfterEach
    fun cleanup() {
        SecurityContextHolder.clearContext()
        RequestContext.clear()
    }

    @Test
    fun `audit log stats without tenant code - tenant_context_required`() {
        val ex = assertThrows<ProblemException> { auditLogController.getStats() }

        assertEquals("tenant_context_required", ex.code)
        verifyNoInteractions(auditLogService)
    }

    @Test
    fun `audit natural query without tenant code - tenant_context_required`() {
        val ex = assertThrows<ProblemException> {
            auditNaturalQueryController.answer(AuditNaturalQueryReq(question = "昨天谁在反复登录失败"))
        }

        assertEquals("tenant_context_required", ex.code)
        verifyNoInteractions(auditNaturalQueryService)
    }

    @Test
    fun `identity natural query without tenant code - tenant_context_required`() {
        // 租户 ID 在上下文中但租户代码为空：租户闸必须仍以 tenant_context_required 拒绝
        RequestContext.setTenantId(42L)

        val ex = assertThrows<ProblemException> {
            identityNaturalQueryController.answer(IdentityNaturalQueryReq(question = "谁持有管理员角色"))
        }

        assertEquals("tenant_context_required", ex.code)
        verifyNoInteractions(identityNaturalQueryService)
    }

    @Test
    fun `trace query by non system admin - access_denied`() {
        val ex = assertThrows<ProblemException> { auditLogController.findByTraceId("trace-1") }

        assertEquals("access_denied", ex.code)
        verifyNoInteractions(auditLogService)
    }

    @Test
    fun `recent-by-user query by non system admin - access_denied`() {
        val ex = assertThrows<ProblemException> {
            auditLogController.findRecentByUserId("u-42", FindRecentByUserIdQuery(limit = 10))
        }

        assertEquals("access_denied", ex.code)
        verifyNoInteractions(auditLogService)
    }

    @Test
    fun `trace query by system admin reaches the service`() {
        SecurityContextHolder.getContext().authentication =
            TestingAuthenticationToken("sys-1", "n/a", "ROLE_system_admin").apply { isAuthenticated = true }

        auditLogController.findByTraceId("trace-1")

        org.mockito.Mockito.verify(auditLogService).findByTraceId("trace-1")
    }
}
