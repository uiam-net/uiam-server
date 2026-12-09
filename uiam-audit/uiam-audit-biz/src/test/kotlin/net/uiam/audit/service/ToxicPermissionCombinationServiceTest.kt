package net.uiam.audit.service

import java.time.OffsetDateTime
import kotlin.test.assertEquals
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.audit.domain.entity.RiskLabelEntity
import net.uiam.audit.domain.enums.MemberRiskLabelEnum
import net.uiam.audit.repository.RiskLabelRepository
import net.uiam.audit.service.impl.RiskProfileService
import net.uiam.audit.service.impl.SecurityAlertServiceImpl
import net.uiam.audit.service.impl.ToxicPermissionCombinationService
import net.uiam.authz.domain.resp.PermissionResp
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.service.IPermissionService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository

/**
 * [ToxicPermissionCombinationService] 单测（Mockito，无 DB；employee-risk-profiling P16）。
 *
 * matcher 沿项目约定：非空参数用 `matcher(x) ?: x` / `capture() ?: 实体()`
 * 规避 Kotlin 非空内建检查（GlobalControllerAuditAspectTest / TenantProvisioningServiceTest 同款）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@DisplayName("危险权限组合检测服务")
class ToxicPermissionCombinationServiceTest {

    private val permissionService = mock(IPermissionService::class.java)
    private val labelRepository = mock(RiskLabelRepository::class.java)
    private val riskProfileService = mock(RiskProfileService::class.java)
    private val securityAlertService = mock(SecurityAlertServiceImpl::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)

    private val service = ToxicPermissionCombinationService(
        permissionService = permissionService,
        riskLabelRepository = labelRepository,
        riskProfileService = riskProfileService,
        securityAlertService = securityAlertService,
        membershipRepository = membershipRepository
    )

    private fun membership(username: String) = MembershipEntity(
        id = 100L, tenantId = 1L, spaceId = 5L, username = username
    )

    @Test
    fun `命中危险组合挂标签并入告警（仅跃迁时）`() {
        `when`(membershipRepository.findMembershipById(100L)).thenReturn(membership("alice"))
        `when`(permissionService.getUserPermissions(100L)).thenReturn(
            listOf(
                PermissionResp(code = "tenant:user:delete"),
                PermissionResp(code = "tenant:role:assign"),
                PermissionResp(code = "tenant:user:list")
            )
        )
        `when`(permissionService.getUserEffectiveRoles(100L)).thenReturn(emptyList())
        `when`(labelRepository.upsertActive(ArgumentMatchers.any(RiskLabelEntity::class.java) ?: RiskLabelEntity()))
            .thenReturn(true)

        service.evaluateMembership(tenantId = 1L, membershipId = 100L, username = "alice")

        // 权限信号：仅 TOXIC 40（无 HIGH_PRIVILEGE）
        val entriesCaptor = ArgumentCaptor.forClass(List::class.java)
            as ArgumentCaptor<List<RiskProfileService.PermissionSignal>>
        verify(riskProfileService).mergePermissionSignals(
            ArgumentMatchers.eq(1L), ArgumentMatchers.eq(5L),
            ArgumentMatchers.eq(100L), ArgumentMatchers.eq("alice") ?: "alice",
            entriesCaptor.capture() ?: emptyList()
        )
        val entries = entriesCaptor.value
        assertEquals(1, entries.size)
        assertEquals(MemberRiskLabelEnum.TOXIC_PERMISSIONS.code, entries[0].code)
        assertEquals(RiskProfileService.WEIGHT_TOXIC_PERMISSIONS, entries[0].weight)

        // 标签挂载 + 跃迁告警
        val labelCaptor = ArgumentCaptor.forClass(RiskLabelEntity::class.java)
        verify(labelRepository).upsertActive(labelCaptor.capture() ?: RiskLabelEntity())
        assertEquals(MemberRiskLabelEnum.TOXIC_PERMISSIONS.code, labelCaptor.value.labelCode)
        verify(securityAlertService, times(1)).recordToxicPermissionCombination(
            ArgumentMatchers.eq(100L),
            ArgumentMatchers.eq("alice") ?: "alice",
            ArgumentMatchers.contains("删除用户") ?: "",
            ArgumentMatchers.eq("high") ?: "high",
            ArgumentMatchers.eq(1L)
        )
    }

    @Test
    fun `scope 角色挂高权限标签且不告警`() {
        `when`(membershipRepository.findMembershipById(100L)).thenReturn(membership("bob"))
        `when`(permissionService.getUserPermissions(100L)).thenReturn(emptyList())
        `when`(permissionService.getUserEffectiveRoles(100L)).thenReturn(
            listOf(
                RoleResp(
                    id = null, tenantId = null, name = "租户管理员", code = "tenant-admin",
                    type = null, status = 1, sort = null, dataScope = null, dataScopeOrgIds = null,
                    isDefault = null, description = null, remark = null, createdAt = null,
                    allPermissionsScope = "tenant"
                )
            )
        )
        `when`(labelRepository.upsertActive(ArgumentMatchers.any(RiskLabelEntity::class.java) ?: RiskLabelEntity()))
            .thenReturn(true)

        service.evaluateMembership(tenantId = 1L, membershipId = 100L, username = "bob")

        val labelCaptor = ArgumentCaptor.forClass(RiskLabelEntity::class.java)
        verify(labelRepository).upsertActive(labelCaptor.capture() ?: RiskLabelEntity())
        assertEquals(MemberRiskLabelEnum.HIGH_PRIVILEGE.code, labelCaptor.value.labelCode)
        verify(securityAlertService, times(0)).recordToxicPermissionCombination(
            ArgumentMatchers.any(Long::class.javaObjectType),
            ArgumentMatchers.any(String::class.java),
            ArgumentMatchers.any(String::class.java),
            ArgumentMatchers.any(String::class.java) ?: "high",
            ArgumentMatchers.any(Long::class.javaObjectType)
        )
    }

    @Test
    fun `权限收敛后摘除标签不再告警`() {
        `when`(membershipRepository.findMembershipById(100L)).thenReturn(membership("carol"))
        `when`(permissionService.getUserPermissions(100L)).thenReturn(
            listOf(PermissionResp(code = "tenant:user:list"))
        )
        `when`(permissionService.getUserEffectiveRoles(100L)).thenReturn(emptyList())

        service.evaluateMembership(tenantId = 1L, membershipId = 100L, username = "carol")

        verify(labelRepository).deactivate(1L, 100L, MemberRiskLabelEnum.TOXIC_PERMISSIONS.code)
        verify(labelRepository).deactivate(1L, 100L, MemberRiskLabelEnum.HIGH_PRIVILEGE.code)
        verify(labelRepository, times(0)).upsertActive(
            ArgumentMatchers.any(RiskLabelEntity::class.java) ?: RiskLabelEntity()
        )
        verify(securityAlertService, times(0)).recordToxicPermissionCombination(
            ArgumentMatchers.any(Long::class.javaObjectType),
            ArgumentMatchers.any(String::class.java),
            ArgumentMatchers.any(String::class.java),
            ArgumentMatchers.any(String::class.java) ?: "high",
            ArgumentMatchers.any(Long::class.javaObjectType)
        )
    }
}
