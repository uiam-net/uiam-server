package net.uiam.authz.security

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.springframework.security.access.AccessDeniedException
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.resp.PermissionResp
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.engine.ModelRoutedPermissionChecker
import net.uiam.authz.service.IPermissionService
import net.uiam.authz.service.PermissionCheckService
import net.uiam.core.exception.PermissionDeniedException

/**
 * 权限码门禁开关单测（permission-gate P12）。
 *
 * 覆盖：开关关闭=注解纯装饰（不咨询权限上下文直接放行）、
 * 开关打开=授权放行/无权限拒绝/system-scope 绕过。
 */
class PermissionGateAspectTest {

    private val permissionContext: PermissionContext = mock(PermissionContext::class.java)
    private val modelRoutedChecker: ModelRoutedPermissionChecker =
        mock(ModelRoutedPermissionChecker::class.java)

    private fun aspect(permissionGateEnabled: Boolean) = PermissionAspect(
        permissionContext = permissionContext,
        modelRoutedChecker = modelRoutedChecker,
        permissionGateEnabled = permissionGateEnabled
    )

    private val joinPoint = mock(org.aspectj.lang.ProceedingJoinPoint::class.java)

    private val annotation = RequiresPermission(value = arrayOf("system:audit:list", "tenant:audit:view"))

    @Test
    fun `gate disabled proceeds without consulting permission context`() {
        `when`(joinPoint.proceed()).thenReturn("ok")

        val result = aspect(permissionGateEnabled = false).checkPermission(joinPoint, annotation)

        assertEquals("ok", result)
        verify(permissionContext, times(0)).getCurrentUserId()
    }

    @Test
    fun `gate enabled grants when permission set contains required code`() {
        `when`(permissionContext.getCurrentUserId()).thenReturn("1001")
        `when`(permissionContext.getCurrentTenantId()).thenReturn("100")
        `when`(permissionContext.isUserSuperAdmin("1001")).thenReturn(false)
        `when`(permissionContext.getUserPermissions("1001")).thenReturn(setOf("tenant:audit:view"))
        `when`(joinPoint.proceed()).thenReturn("ok")

        val result = aspect(permissionGateEnabled = true).checkPermission(joinPoint, annotation)

        assertEquals("ok", result)
    }

    @Test
    fun `gate enabled denies when permission set lacks required codes`() {
        `when`(permissionContext.getCurrentUserId()).thenReturn("1001")
        `when`(permissionContext.getCurrentTenantId()).thenReturn("100")
        `when`(permissionContext.isUserSuperAdmin("1001")).thenReturn(false)
        `when`(permissionContext.getUserPermissions("1001")).thenReturn(setOf("user:read"))

        assertThrows(PermissionDeniedException::class.java) {
            aspect(permissionGateEnabled = true).checkPermission(joinPoint, annotation)
        }
        verify(joinPoint, times(0)).proceed()
    }

    @Test
    fun `gate enabled unauthenticated throws access denied`() {
        `when`(permissionContext.getCurrentUserId()).thenReturn(null)
        `when`(permissionContext.getCurrentTenantId()).thenReturn("100")

        assertThrows(AccessDeniedException::class.java) {
            aspect(permissionGateEnabled = true).checkPermission(joinPoint, annotation)
        }
    }

    @Test
    fun `gate enabled super admin bypasses check`() {
        `when`(permissionContext.getCurrentUserId()).thenReturn("9")
        `when`(permissionContext.getCurrentTenantId()).thenReturn("100")
        `when`(permissionContext.isUserSuperAdmin("9")).thenReturn(true)
        `when`(joinPoint.proceed()).thenReturn("ok")

        val result = aspect(permissionGateEnabled = true).checkPermission(joinPoint, annotation)

        assertEquals("ok", result)
        verify(permissionContext, times(0)).getUserPermissions("9")
    }

    // ========== 生产形状断言：scope 角色 → 类别收窄码集（门禁翻转前置语义） ==========

    private fun role(scope: String?, code: String = "tenant_admin"): RoleResp = RoleResp(
        id = "role-uuid-1",
        tenantId = "tenant-uuid-1",
        name = "Tenant Admin",
        code = code,
        type = "builtin",
        allPermissionsScope = scope,
        status = 1,
        sort = 0,
        dataScope = DataScopeEnum.ALL,
        dataScopeOrgIds = null,
        isDefault = false,
        description = null,
        remark = null,
        createdAt = null
    )

    private fun permission(code: String): PermissionResp = PermissionResp(code = code)

    /**
     * 生产形状：租户持有 tenant scope 角色 → 上下文返回类别收窄的具体码集
     * （category≠SYSTEM 租户边界内），不再是哨兵 "*"。这是 Task 3 门禁翻转的
     * 前置语义：字面 in 匹配必须能命中真实码。
     */
    @Test
    fun `context expansion returns category-narrowed concrete codes for tenant scope role`() {
        val permissionService = mock(IPermissionService::class.java)
        val context = PermissionContext(
            permissionService = permissionService,
            permissionCheckService = mock(PermissionCheckService::class.java)
        )
        val narrowedCodes = setOf("tenant:user:read", "tenant:user:update", "space:doc:read")
        `when`(permissionService.getUserEffectiveRoles(1001L)).thenReturn(listOf(role("tenant")))
        `when`(permissionService.getUserPermissions(1001L))
            .thenReturn(narrowedCodes.map(::permission))

        val result = context.getUserPermissions("1001")

        assertEquals(narrowedCodes, result)
        assertFalse(result.contains("*"), "不得返回哨兵 '*'——PermissionAspect 做字面 in 匹配")
        assertTrue(result.all { it != "system:tenant:manage" }, "tenant scope 展开不含 SYSTEM 类别码")
    }

    @Test
    fun `context expansion returns explicit binding codes when user holds no scope role`() {
        val permissionService = mock(IPermissionService::class.java)
        val context = PermissionContext(
            permissionService = permissionService,
            permissionCheckService = mock(PermissionCheckService::class.java)
        )
        val explicitCodes = setOf("tenant:audit:view")
        `when`(permissionService.getUserEffectiveRoles(1002L)).thenReturn(listOf(role(null, "auditor")))
        `when`(permissionService.getUserPermissions(1002L))
            .thenReturn(explicitCodes.map(::permission))

        val result = context.getUserPermissions("1002")

        assertEquals(explicitCodes, result)
    }

    /**
     * 权限上下文不得自建永不失效的本地缓存：此前按用户缓存在 ConcurrentHashMap 里且全仓没有任何
     * 调用方清它，角色变更对已见用户不生效（回收角色后仍放行、授角后仍拒绝）。权限与超管判定
     * 每次现查；角色变更的失效由 PermissionCacheManagementService 管理的 Redis 缓存（user:roles）承担。
     */
    @Test
    fun `context expansion reflects permission changes immediately`() {
        val permissionService = mock(IPermissionService::class.java)
        val context = PermissionContext(
            permissionService = permissionService,
            permissionCheckService = mock(PermissionCheckService::class.java)
        )
        `when`(permissionService.getUserEffectiveRoles(1001L)).thenReturn(listOf(role("tenant")))
        `when`(permissionService.getUserPermissions(1001L))
            .thenReturn(listOf(permission("tenant:user:read")))
            .thenReturn(listOf(permission("tenant:user:read"), permission("e2e:order:read")))

        assertEquals(setOf("tenant:user:read"), context.getUserPermissions("1001"))
        // 角色变更（另一实例清掉了 user:roles / 重新展开）后，下一次判定必须看到新权限
        assertEquals(setOf("tenant:user:read", "e2e:order:read"), context.getUserPermissions("1001"))
    }

    @Test
    fun `super admin judgement reflects role changes immediately`() {
        val permissionService = mock(IPermissionService::class.java)
        val context = PermissionContext(
            permissionService = permissionService,
            permissionCheckService = mock(PermissionCheckService::class.java)
        )
        `when`(permissionService.getUserEffectiveRoles(1001L))
            .thenReturn(listOf(role("tenant")))
            .thenReturn(listOf(role("system")))

        assertFalse(context.isUserSuperAdmin("1001"))
        assertTrue(context.isUserSuperAdmin("1001"), "被授予 system scope 角色后判定必须立即翻转（回收同理）")
    }

    @Test
    fun `context expansion returns empty set for non-numeric user id`() {
        val permissionService = mock(IPermissionService::class.java)
        val context = PermissionContext(
            permissionService = permissionService,
            permissionCheckService = mock(PermissionCheckService::class.java)
        )

        val result = context.getUserPermissions("not-a-number")

        assertEquals(emptySet<String>(), result)
        verify(permissionService, times(0)).getUserPermissions(0L)
    }

    /**
     * 门禁契约（生产形状模拟）：上下文返回类别收窄码集后，aspect 字面 in 匹配
     * 对集内码放行——模拟 Task 3 翻转后的生产行为。
     */
    @Test
    fun `gate enabled grants code within tenant scope narrowed expansion`() {
        // tenant scope 收窄集：含 tenant:audit:view，不含 SYSTEM 类别的 system:audit:list
        val narrowedSet = setOf(
            "tenant:audit:view", "tenant:user:read", "tenant:user:update",
            "space:doc:read", "space:doc:write"
        )
        `when`(permissionContext.getCurrentUserId()).thenReturn("1001")
        `when`(permissionContext.getCurrentTenantId()).thenReturn("100")
        `when`(permissionContext.isUserSuperAdmin("1001")).thenReturn(false)
        `when`(permissionContext.getUserPermissions("1001")).thenReturn(narrowedSet)
        `when`(joinPoint.proceed()).thenReturn("ok")

        val result = aspect(permissionGateEnabled = true).checkPermission(joinPoint, annotation)

        assertEquals("ok", result)
    }

    /**
     * 门禁契约（生产形状模拟）：SYSTEM 类别码不在 tenant scope 收窄集内，
     * 即使 any-of 注解含其他码也必须拒绝——收窄语义是 Task 3 的安全边界。
     */
    @Test
    fun `gate enabled denies system category code for tenant scope user`() {
        val narrowedSet = setOf("tenant:user:read", "tenant:user:update")
        `when`(permissionContext.getCurrentUserId()).thenReturn("1001")
        `when`(permissionContext.getCurrentTenantId()).thenReturn("100")
        `when`(permissionContext.isUserSuperAdmin("1001")).thenReturn(false)
        `when`(permissionContext.getUserPermissions("1001")).thenReturn(narrowedSet)

        val systemOnlyAnnotation = RequiresPermission(value = arrayOf("system:audit:list"))

        assertThrows(PermissionDeniedException::class.java) {
            aspect(permissionGateEnabled = true).checkPermission(joinPoint, systemOnlyAnnotation)
        }
        verify(joinPoint, times(0)).proceed()
    }
}
