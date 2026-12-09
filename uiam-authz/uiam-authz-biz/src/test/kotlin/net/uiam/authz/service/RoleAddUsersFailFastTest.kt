package net.uiam.authz.service

import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verifyNoInteractions
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RolePermissionRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.impl.RoleServiceImpl
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQueryService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * 评审 fix 3b：addUsersToRole 对解析失败的用户ID（如误传 uuid）必须整批 fail-fast
 * （VALIDATION_ERROR），不得静默丢弃返回 0——否则调用方误以为分配成功。
 * 在 RoleServiceImpl 层直测：校验先于任何仓储/缓存交互，多数依赖无需 stub。
 */
class RoleAddUsersFailFastTest {

    private val tenantRepository = mock(TenantRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val permissionService = mock(IPermissionService::class.java)
    private val tenantQueryService = mock(ITenantQueryService::class.java)
    private val roleRepository = mock(RoleRepository::class.java)
    private val permissionRepository = mock(PermissionRepository::class.java)
    private val subjectRoleRepository = mock(SubjectRoleRepository::class.java)
    private val rolePermissionRepository = mock(RolePermissionRepository::class.java)
    private val roleDataPermissionRepository = mock(net.uiam.authz.repository.RoleDataPermissionRepository::class.java)
    private val permissionCacheManagementService = mock(PermissionCacheManagementService::class.java)

    private val service = RoleServiceImpl(
        tenantRepository,
        membershipRepository,
        SnowflakeIdGenerator(workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z")),
        permissionService,
        tenantQueryService,
        roleRepository,
        permissionRepository,
        subjectRoleRepository,
        rolePermissionRepository,
        roleDataPermissionRepository,
        permissionCacheManagementService,
        org.mockito.Mockito.mock(org.springframework.context.ApplicationEventPublisher::class.java),
        org.mockito.Mockito.mock(net.uiam.authz.engine.SodConstraintService::class.java)
    )

    @Test
    fun `addUsersToRole fails fast on unparseable user ids before any write`() {
        val invalidUuid = "0196f5d6-8d2c-7e4d-88c4-dfe4ee776111"

        val ex = assertThrows(ProblemException::class.java) {
            service.addUsersToRole(1L, listOf("123", invalidUuid))
        }

        assertTrue(
            ex.message!!.contains(invalidUuid),
            "错误信息必须列出解析失败的元素: ${ex.message}"
        )
        // fail-fast 必须发生在任何持久化/缓存失效之前
        verifyNoInteractions(subjectRoleRepository)
        verifyNoInteractions(rolePermissionRepository)
        verifyNoInteractions(permissionCacheManagementService)
    }
}
