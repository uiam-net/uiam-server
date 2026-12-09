package net.uiam.authz.service.impl

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RolePermissionRepository
import net.uiam.authz.service.PermissionCacheManagementService
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Instant

/**
 * 删除租户权限的级联行为：
 *
 * - 权限删除是终态（无恢复路径），必须同步清掉指向它的全部角色挂链，
 *   否则角色的权限列表与生效权限集里残留死链；
 * - 软删后必须全量失效权限缓存，否则 user:permissions / permission:check
 *   还会按旧 code 继续授权到 TTL；
 * - 系统权限 / 有子权限的拒绝路径必须发生在任何清链与失效之前。
 *
 * DSL 侧用 MockDataProvider 驱动真实 DSLContext（同 RoleConflictRepositoryQueryTest
 * 的基建），count 查询统一回一行计数值。
 */
class TenantPermissionDeleteLinksTest {

    private class CountingProvider : MockDataProvider {
        val sqls = mutableListOf<String>()

        /** fetchCount（子权限计数）返回的计数值 */
        var countValue: Long = 0

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase().replace("`", "")
            sqls.add(sql)
            val dsl = DSL.using(SQLDialect.MYSQL)
            // fetchCount 需要一行计数值（否则 NPE，见 RoleConflictRepositoryQueryTest 同款处理）
            if (sql.startsWith("select count(")) {
                val countField = DSL.field("count", Long::class.java)
                val record = dsl.newRecord(countField)
                record.set(countField, countValue)
                val result = dsl.newResult(countField)
                result.add(record)
                return arrayOf(MockResult(1, result))
            }
            return arrayOf(MockResult(0, dsl.newResult()))
        }
    }

    private val tenantRepository = mock(TenantRepository::class.java)
    private val spaceRepository = mock(SpaceRepository::class.java)
    private val permissionRepository = mock(PermissionRepository::class.java)
    private val rolePermissionRepository = mock(RolePermissionRepository::class.java)
    private val permissionCacheManagementService = mock(PermissionCacheManagementService::class.java)
    private val snowflakeIdGenerator =
        SnowflakeIdGenerator(workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z"))

    private val provider = CountingProvider()
    private val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)

    private val service = TenantPermissionServiceImpl(
        tenantRepository,
        spaceRepository,
        permissionRepository,
        snowflakeIdGenerator,
        dsl,
        rolePermissionRepository,
        permissionCacheManagementService
    )

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(10L)
        RequestContext.setSpaceId(20L)
    }

    @AfterEach
    fun tearDown() = RequestContext.clear()

    private fun stubPermission(id: Long, code: String, isSystem: Boolean) {
        `when`(
            permissionRepository.findByUuid("perm-uuid", 10L, 20L)
        ).thenReturn(
            PermissionEntity(
                id = id,
                uuid = "perm-uuid",
                tenantId = 10L,
                spaceId = 20L,
                code = code,
                isSystem = isSystem
            )
        )
    }

    @Test
    fun `delete clears role links and evicts permission cache`() {
        stubPermission(id = 42L, code = "doc:doc:read", isSystem = false)
        `when`(rolePermissionRepository.deleteByPermissionId(42L)).thenReturn(3)

        service.deleteTenantPermission("perm-uuid")

        // 软删 UPDATE 已落库，清链与缓存失效发生在其后
        assertTrue(
            provider.sqls.any { it.startsWith("update authz_permissions") },
            "应先执行权限软删 UPDATE: ${provider.sqls}"
        )
        inOrder(rolePermissionRepository, permissionCacheManagementService).apply {
            verify(rolePermissionRepository).deleteByPermissionId(42L)
            verify(permissionCacheManagementService).evictAll()
        }
    }

    @Test
    fun `delete still evicts cache when zero links referenced the permission`() {
        stubPermission(id = 42L, code = "doc:doc:read", isSystem = false)
        `when`(rolePermissionRepository.deleteByPermissionId(42L)).thenReturn(0)

        service.deleteTenantPermission("perm-uuid")

        verify(rolePermissionRepository).deleteByPermissionId(42L)
        verify(permissionCacheManagementService).evictAll()
    }

    @Test
    fun `delete rejects system permission before touching links or cache`() {
        stubPermission(id = 43L, code = "system:tenant:manage", isSystem = true)

        val ex = assertThrows(ProblemException::class.java) {
            service.deleteTenantPermission("perm-uuid")
        }

        assertEquals("permission_delete_denied", ex.code)
        verifyNoInteractions(rolePermissionRepository, permissionCacheManagementService)
    }

    @Test
    fun `delete rejects permission with children before touching links or cache`() {
        provider.countValue = 2
        stubPermission(id = 44L, code = "doc:doc:parent", isSystem = false)

        val ex = assertThrows(ProblemException::class.java) {
            service.deleteTenantPermission("perm-uuid")
        }

        assertEquals("permission_has_children", ex.code)
        verifyNoInteractions(rolePermissionRepository, permissionCacheManagementService)
    }
}
