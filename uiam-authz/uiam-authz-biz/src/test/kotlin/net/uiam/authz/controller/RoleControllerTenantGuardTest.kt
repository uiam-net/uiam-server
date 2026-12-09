package net.uiam.authz.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authz.controller.tenant.RoleController
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.service.IRoleService
import net.uiam.authz.service.impl.RoleChangeImpactService
import net.uiam.authz.service.impl.RoleSummaryGenerationService
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IMembershipBaseService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * R18：RoleController 跨租户守卫的业务出口验证。
 *
 * - 跨租户访问对外与「查不到」同码（404 role_not_found），detail 用不泄露的中性文案；
 * - 租户上下文缺失 → 401 tenant_context_required；
 * - 同租户访问成功路径不受影响。
 */
class RoleControllerTenantGuardTest {

    private val roleService = mock(IRoleService::class.java)
    private val membershipService = mock(IMembershipBaseService::class.java)
    private val controller = RoleController(
        roleService,
        membershipService,
        mock(RoleSummaryGenerationService::class.java),
        mock(RoleChangeImpactService::class.java),
        mock(TenantRepository::class.java)
    )

    @BeforeEach
    fun setUp() = RequestContext.setTenant(7L, "t7")

    @AfterEach
    fun tearDown() = RequestContext.clear()

    private fun role(internalTenantId: Long?) = RoleResp(
        id = "role-uuid-1",
        internalId = 1L,
        tenantId = "tenant-uuid-x",
        internalTenantId = internalTenantId,
        name = "role-a",
        code = "role_a",
        type = "CUSTOM",
        status = 1,
        sort = 0,
        isDefault = false,
        description = null,
        remark = null,
        createdAt = null
    )

    /** 跨租户守卫：中性 404（role_not_found / "角色不存在"），不泄露跨租户语义与目标租户 id */
    @Test
    fun `cross tenant role access reports neutral not found`() {
        `when`(roleService.getByUuid("role-uuid-1")).thenReturn(role(internalTenantId = 99L))

        val ex = assertThrows(ProblemException::class.java) {
            controller.getRole("role-uuid-1")
        }

        assertEquals("role_not_found", ex.code)
        assertEquals("角色不存在", ex.detail)
        assertFalse(ex.detail!!.contains("无权访问"))
        assertFalse(ex.detail!!.contains("99"))
    }

    /**
     * 不存在的角色与跨租户守卫同码同形（防枚举）。此前查不到走 NoSuchElementException →
     * 通用 not_found 且 detail 回显 id，与守卫的 role_not_found / "角色不存在" 可区分。
     */
    @Test
    fun `absent role is indistinguishable from cross tenant access`() {
        `when`(roleService.getByUuid("role-uuid-x")).thenReturn(null)

        val absent = assertThrows(ProblemException::class.java) {
            controller.getRole("role-uuid-x")
        }

        assertEquals("role_not_found", absent.code)
        assertEquals("角色不存在", absent.detail)
        assertFalse(absent.detail!!.contains("role-uuid-x"))
    }

    /** 租户上下文缺失：401 tenant_context_required（原裸 IllegalStateException 500） */
    @Test
    fun `missing tenant context reports tenant_context_required`() {
        RequestContext.clear()
        `when`(roleService.getByUuid("role-uuid-1")).thenReturn(role(internalTenantId = 7L))

        val ex = assertThrows(ProblemException::class.java) {
            controller.getRole("role-uuid-1")
        }

        assertEquals("tenant_context_required", ex.code)
    }

    /** 同租户访问：守卫放行，成功路径不变 */
    @Test
    fun `same tenant role access passes guard`() {
        `when`(roleService.getByUuid("role-uuid-1")).thenReturn(role(internalTenantId = 7L))

        assertEquals("role-uuid-1", controller.getRole("role-uuid-1").id)
    }
}
