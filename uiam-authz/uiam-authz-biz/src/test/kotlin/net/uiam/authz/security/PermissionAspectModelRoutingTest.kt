package net.uiam.authz.security

import kotlin.test.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.security.access.AccessDeniedException
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.engine.ModelRoutedPermissionChecker
import net.uiam.core.exception.PermissionDeniedException

/**
 * PermissionAspect 的空间模型路由测试（多模型权限系统 Task 10）。
 *
 * 覆盖：system-scope 绕过在 ABAC 空间依然生效（全模型一致）、ABAC 空间逐权限路由、
 * RBAC 空间走存量权限集合路径。
 */
class PermissionAspectModelRoutingTest {

    private val permissionContext: PermissionContext = Mockito.mock(PermissionContext::class.java)
    private val modelRoutedChecker: ModelRoutedPermissionChecker =
        Mockito.mock(ModelRoutedPermissionChecker::class.java)

    private fun aspect(permissionGateEnabled: Boolean = true) = PermissionAspect(
        permissionContext = permissionContext,
        modelRoutedChecker = modelRoutedChecker,
        permissionGateEnabled = permissionGateEnabled,
    )

    private val joinPoint = Mockito.mock(org.aspectj.lang.ProceedingJoinPoint::class.java)
    private val annotation = RequiresPermission(value = arrayOf("tenant:audit:view"))

    private fun stubContext(userId: String?, superAdmin: Boolean = false) {
        Mockito.`when`(permissionContext.getCurrentUserId()).thenReturn(userId)
        Mockito.`when`(permissionContext.getCurrentTenantId()).thenReturn("100")
        if (userId != null) {
            Mockito.`when`(permissionContext.isUserSuperAdmin(userId)).thenReturn(superAdmin)
        }
    }

    private fun boundModel(model: AuthzModelTypeEnum?) {
        Mockito.`when`(modelRoutedChecker.currentModel()).thenReturn(model)
    }

    @Test
    fun `system scope user bypasses even on abac space`() {
        stubContext("1001", superAdmin = true)
        boundModel(AuthzModelTypeEnum.ABAC)
        Mockito.`when`(joinPoint.proceed()).thenReturn("ok")

        assertEquals("ok", aspect().checkPermission(joinPoint, annotation))

        Mockito.verify(modelRoutedChecker, Mockito.times(0)).hasPermission(Mockito.anyLong(), Mockito.anyString())
    }

    @Test
    fun `abac space routes per permission and permits`() {
        stubContext("1001")
        boundModel(AuthzModelTypeEnum.ABAC)
        Mockito.`when`(modelRoutedChecker.hasPermission(1001L, "tenant:audit:view")).thenReturn(true)
        Mockito.`when`(joinPoint.proceed()).thenReturn("ok")

        assertEquals("ok", aspect().checkPermission(joinPoint, annotation))

        Mockito.verify(permissionContext, Mockito.times(0)).getUserPermissions("1001")
    }

    @Test
    fun `abac space denies when routed check fails`() {
        stubContext("1001")
        boundModel(AuthzModelTypeEnum.ABAC)
        Mockito.`when`(modelRoutedChecker.hasPermission(1001L, "tenant:audit:view")).thenReturn(false)

        assertThrows(PermissionDeniedException::class.java) {
            aspect().checkPermission(joinPoint, annotation)
        }
    }

    @Test
    fun `abac space denies non numeric user id`() {
        stubContext("not-a-number")
        boundModel(AuthzModelTypeEnum.ABAC)

        assertThrows(PermissionDeniedException::class.java) {
            aspect().checkPermission(joinPoint, annotation)
        }
    }

    @Test
    fun `rbac space keeps legacy permission set path`() {
        stubContext("1001")
        boundModel(AuthzModelTypeEnum.RBAC)
        Mockito.`when`(permissionContext.getUserPermissions("1001")).thenReturn(setOf("tenant:audit:view"))
        Mockito.`when`(joinPoint.proceed()).thenReturn("ok")

        assertEquals("ok", aspect().checkPermission(joinPoint, annotation))

        Mockito.verify(modelRoutedChecker, Mockito.times(0)).hasPermission(Mockito.anyLong(), Mockito.anyString())
    }

    @Test
    fun `unauthenticated user denied before routing`() {
        stubContext(null)
        boundModel(AuthzModelTypeEnum.ABAC)

        assertThrows(AccessDeniedException::class.java) {
            aspect().checkPermission(joinPoint, annotation)
        }
    }
}
