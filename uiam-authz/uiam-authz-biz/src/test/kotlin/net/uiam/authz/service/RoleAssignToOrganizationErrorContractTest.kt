package net.uiam.authz.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleDataPermissionRepository
import net.uiam.authz.repository.RolePermissionRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.impl.RoleServiceImpl
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQueryService
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Instant

/**
 * assignToOrganization 错误契约（R18 统一错误出口收尾）：
 * 未实现的组织角色分配不再抛 `NotImplementedError`（Error 绕过统一出口的 Exception
 * 兜底，落成容器错误页），改为 throwError(NOT_IMPLEMENTED) → problem+json
 * `not_implemented`（501）。
 */
class RoleAssignToOrganizationErrorContractTest {

    private val service = RoleServiceImpl(
        mock(TenantRepository::class.java),
        mock(MembershipRepository::class.java),
        SnowflakeIdGenerator(workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z")),
        mock(IPermissionService::class.java),
        mock(ITenantQueryService::class.java),
        mock(RoleRepository::class.java),
        mock(PermissionRepository::class.java),
        mock(SubjectRoleRepository::class.java),
        mock(RolePermissionRepository::class.java),
        mock(RoleDataPermissionRepository::class.java),
        mock(PermissionCacheManagementService::class.java),
        mock(org.springframework.context.ApplicationEventPublisher::class.java),
        mock(net.uiam.authz.engine.SodConstraintService::class.java)
    )

    @Test
    fun `assignToOrganization is not implemented and exits as not_implemented problem`() {
        val ex = assertThrows(ProblemException::class.java) {
            service.assignToOrganization(orgId = 1L, roleId = 2L, createdBy = 3L)
        }
        assertEquals("not_implemented", ex.code)
    }
}
