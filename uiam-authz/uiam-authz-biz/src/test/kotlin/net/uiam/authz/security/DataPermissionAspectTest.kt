package net.uiam.authz.security

import org.aspectj.lang.ProceedingJoinPoint
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import net.uiam.authz.annotation.RequiresDataPermission
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.resp.DataScopeResult
import net.uiam.authz.service.IPermissionService
import net.uiam.core.exception.PermissionDeniedException
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 数据权限切面单测（数据权限 C3）。
 *
 * 覆盖四档范围（ALL/DEPT/SELF/CUSTOM）的结果层过滤语义：
 * ALL 放行、SELF 按 column 判归属、DEPT/CUSTOM 按 deptColumn 组织可见集过滤
 * （集合字段任一命中）、orgArgIndex 组织参数整体门禁、DEPT 无组织维度时降级 SELF、
 * PageResult 行过滤保留过滤前 total、超级管理员绕过、范围加载失败 fail-closed、
 * 注解缺列配置视为装配错误（IllegalStateException）。
 */
class DataPermissionAspectTest {

    private val permissionContext: PermissionContext = mock(PermissionContext::class.java)
    private val permissionService: IPermissionService = mock(IPermissionService::class.java)
    private val joinPoint: ProceedingJoinPoint = mock(ProceedingJoinPoint::class.java)

    private val aspect = DataPermissionAspect(permissionContext, permissionService)

    /** 模拟带 @JsonIgnore 内部字段的行对象（用户列表挂点形状） */
    private data class RowUser(
        val username: String,
        val internalId: String?,
        val internalOrgUuids: List<String>?
    )

    private fun authenticatedUser(userId: Long) {
        `when`(permissionContext.getCurrentUserId()).thenReturn(userId.toString())
        `when`(permissionContext.isUserSuperAdmin(userId.toString())).thenReturn(false)
    }

    // ========== ALL / 放行分支 ==========

    @Test
    fun `all scope passes result through untouched`() {
        authenticatedUser(1001L)
        `when`(permissionService.getUserDataScope(1001L)).thenReturn(DataScopeResult.all())
        val rows = listOf(RowUser("alice", "1001", listOf("org-a")))
        `when`(joinPoint.proceed()).thenReturn(rows)

        val result = aspect.filterDataByPermission(joinPoint, RequiresDataPermission(column = "internalId"))

        assertEquals(rows, result)
        verify(joinPoint, times(1)).proceed()
    }

    @Test
    fun `super admin bypasses without loading scope`() {
        `when`(permissionContext.getCurrentUserId()).thenReturn("9")
        `when`(permissionContext.isUserSuperAdmin("9")).thenReturn(true)
        `when`(joinPoint.proceed()).thenReturn("ok")

        val result = aspect.filterDataByPermission(joinPoint, RequiresDataPermission(column = "internalId"))

        assertEquals("ok", result)
        verify(permissionService, times(0)).getUserDataScope(9L)
    }

    @Test
    fun `unauthenticated request is denied`() {
        `when`(permissionContext.getCurrentUserId()).thenReturn(null)

        assertThrows(PermissionDeniedException::class.java) {
            aspect.filterDataByPermission(joinPoint, RequiresDataPermission(column = "internalId"))
        }
        verify(joinPoint, times(0)).proceed()
    }

    @Test
    fun `scope load failure fails closed with denial`() {
        authenticatedUser(1001L)
        `when`(permissionService.getUserDataScope(1001L)).thenThrow(IllegalStateException("repo down"))

        assertThrows(PermissionDeniedException::class.java) {
            aspect.filterDataByPermission(joinPoint, RequiresDataPermission(column = "internalId"))
        }
        verify(joinPoint, times(0)).proceed()
    }

    // ========== SELF 档 ==========

    @Test
    fun `self scope filters list rows by ownership column`() {
        authenticatedUser(1001L)
        `when`(permissionService.getUserDataScope(1001L)).thenReturn(DataScopeResult.self(1001L))
        `when`(joinPoint.proceed()).thenReturn(
            listOf(
                RowUser("alice", "1001", listOf("org-a")),
                RowUser("bob", "1002", listOf("org-a"))
            )
        )

        val result = aspect.filterDataByPermission(joinPoint, RequiresDataPermission(column = "internalId"))

        @Suppress("UNCHECKED_CAST")
        val rows = result as List<RowUser>
        assertEquals(listOf("alice"), rows.map { it.username }, "仅保留本人行")
    }

    @Test
    fun `self scope single object mismatch throws denial`() {
        authenticatedUser(1001L)
        `when`(permissionService.getUserDataScope(1001L)).thenReturn(DataScopeResult.self(1001L))
        `when`(joinPoint.proceed()).thenReturn(RowUser("bob", "1002", listOf("org-a")))

        assertThrows(PermissionDeniedException::class.java) {
            aspect.filterDataByPermission(joinPoint, RequiresDataPermission(column = "internalId"))
        }
    }

    @Test
    fun `self scope filters page result keeping pre-filter total`() {
        authenticatedUser(1001L)
        `when`(permissionService.getUserDataScope(1001L)).thenReturn(DataScopeResult.self(1001L))
        val page = PageResult.of(
            listOf(
                RowUser("alice", "1001", listOf("org-a")),
                RowUser("bob", "1002", listOf("org-a"))
            ),
            42L, 1L, 10L
        )
        `when`(joinPoint.proceed()).thenReturn(page)

        val result = aspect.filterDataByPermission(joinPoint, RequiresDataPermission(column = "internalId"))

        val filtered = result as PageResult<*>
        assertEquals(1, filtered.data.size, "仅保留本人行")
        assertEquals(42L, filtered.pagination.total, "total 保持过滤前值（首期权衡，见注解 KDoc）")
        assertEquals(1L, filtered.pagination.page)
        assertEquals(10L, filtered.pagination.size)
    }

    @Test
    fun `self scope without declared column is misconfiguration`() {
        authenticatedUser(1001L)
        `when`(permissionService.getUserDataScope(1001L)).thenReturn(DataScopeResult.self(1001L))

        assertThrows(IllegalStateException::class.java) {
            aspect.filterDataByPermission(joinPoint, RequiresDataPermission())
        }
        verify(joinPoint, times(0)).proceed()
    }

    // ========== DEPT / CUSTOM 档 ==========

    @Test
    fun `dept scope filters rows by dept column with collection any match`() {
        authenticatedUser(1001L)
        val scope = DataScopeResult(
            type = DataScopeEnum.DEPT_AND_SUB,
            deptIds = listOf("org-a", "org-a-1"),
            orgId = "org-a"
        )
        `when`(permissionService.getUserDataScope(1001L)).thenReturn(scope)
        `when`(joinPoint.proceed()).thenReturn(
            listOf(
                RowUser("alice", "1001", listOf("org-a", "org-z")),   // 任一命中 → 可见
                RowUser("bob", "1002", listOf("org-b")),              // 未命中 → 过滤
                RowUser("carol", "1003", null)                        // 无组织 → 过滤
            )
        )

        val result = aspect.filterDataByPermission(
            joinPoint,
            RequiresDataPermission(column = "internalId", deptColumn = "internalOrgUuids")
        )

        @Suppress("UNCHECKED_CAST")
        val rows = result as List<RowUser>
        assertEquals(listOf("alice"), rows.map { it.username })
    }

    @Test
    fun `custom scope org arg gate passes visible org and blocks invisible org`() {
        authenticatedUser(1001L)
        val scope = DataScopeResult(type = DataScopeEnum.CUSTOM, deptIds = listOf("org-a", "org-b"))
        `when`(permissionService.getUserDataScope(1001L)).thenReturn(scope)

        // 可见组织：整体放行
        `when`(joinPoint.args).thenReturn(arrayOf<Any?>("org-a", 1, 10))
        `when`(joinPoint.proceed()).thenReturn("members-of-org-a")
        assertEquals(
            "members-of-org-a",
            aspect.filterDataByPermission(joinPoint, RequiresDataPermission(orgArgIndex = 0))
        )
        verify(joinPoint, times(1)).proceed()

        // 不可见组织：整体 403，不执行原方法
        `when`(joinPoint.args).thenReturn(arrayOf<Any?>("org-x", 1, 10))
        assertThrows(PermissionDeniedException::class.java) {
            aspect.filterDataByPermission(joinPoint, RequiresDataPermission(orgArgIndex = 0))
        }
        verify(joinPoint, times(1)).proceed()
    }

    @Test
    fun `dept scope degrades to self filtering when only column declared`() {
        authenticatedUser(1001L)
        val scope = DataScopeResult(
            type = DataScopeEnum.DEPT_ONLY,
            deptIds = listOf("org-a"),
            orgId = "org-a",
            userId = "1001"
        )
        `when`(permissionService.getUserDataScope(1001L)).thenReturn(scope)
        `when`(joinPoint.proceed()).thenReturn(
            listOf(
                RowUser("alice", "1001", null),
                RowUser("bob", "1002", null)
            )
        )

        // 审计日志形状：行无组织维度，只有 actor 列 → DEPT 降级按 SELF 列过滤（欠暴露方向安全）
        val result = aspect.filterDataByPermission(joinPoint, RequiresDataPermission(column = "internalId"))

        @Suppress("UNCHECKED_CAST")
        val rows = result as List<RowUser>
        assertEquals(listOf("alice"), rows.map { it.username })
    }

    @Test
    fun `dept scope without any column config is misconfiguration`() {
        authenticatedUser(1001L)
        `when`(permissionService.getUserDataScope(1001L))
            .thenReturn(DataScopeResult(type = DataScopeEnum.DEPT_ONLY, deptIds = listOf("org-a")))

        assertThrows(IllegalStateException::class.java) {
            aspect.filterDataByPermission(joinPoint, RequiresDataPermission())
        }
        verify(joinPoint, times(0)).proceed()
    }

    @Test
    fun `missing field on row is filtered fail closed`() {
        authenticatedUser(1001L)
        `when`(permissionService.getUserDataScope(1001L)).thenReturn(DataScopeResult.self(1001L))
        // NoSuchFieldException → readField 返回 null → 行被过滤（fail-closed）
        `when`(joinPoint.proceed()).thenReturn(listOf("plain-string-row"))

        val result = aspect.filterDataByPermission(joinPoint, RequiresDataPermission(column = "internalId"))

        assertTrue((result as List<*>).isEmpty(), "字段读取失败的行应被过滤")
    }
}
