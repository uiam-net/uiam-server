package net.uiam.audit.service.impl

import org.springframework.stereotype.Service
import net.uiam.audit.domain.entity.RiskLabelEntity
import net.uiam.audit.domain.enums.MemberRiskLabelEnum
import net.uiam.audit.repository.RiskLabelRepository
import net.uiam.authz.service.IPermissionService
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runWithTenantId
import net.uiam.core.repository.MembershipRepository
import tools.jackson.databind.json.JsonMapper
import java.time.OffsetDateTime

/**
 * 危险权限组合检测服务（employee-risk-profiling P16，toxic combination）。
 *
 * 对"员工分类"的安全侧正确打开方式：分类对象是**权限组合**而非人本身
 * （伦理争议最小）。触发时机：PrivilegeChangedEvent（GRANT/REVOKE 后重算）
 * 与画像详情页手动 recalculate。
 *
 * 检测口径：
 * - 权限码集合经 [IPermissionService#getUserPermissions]（含 all_permissions_scope
 *   的 scope 展开语义，超管不会被漏判）；
 * - 危险组合为内置默认集（真实种子权限码），命中即挂 TOXIC_PERMISSIONS 标签 +
 *   落 `toxic_permission_combination` 告警（仅 inactive→active 跃迁时告警，防刷屏）；
 * - 持有全量权限范围角色（system/tenant/space scope）挂 HIGH_PRIVILEGE 标签。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Service
open class ToxicPermissionCombinationService(
    private val permissionService: IPermissionService,
    private val riskLabelRepository: RiskLabelRepository,
    private val riskProfileService: RiskProfileService,
    private val securityAlertService: SecurityAlertServiceImpl,
    private val membershipRepository: MembershipRepository
) {

    private val jsonMapper = JsonMapper.builder().findAndAddModules().build()

    /**
     * 全量评估某成员的权限类信号与标签。
     * GRANT/REVOKE 事件与手动 recalculate 共用此入口。
     */
    open fun evaluateMembership(tenantId: Long, membershipId: Long, username: String?) {
        val executor: () -> Unit = { doEvaluate(tenantId, membershipId, username) }
        if (RequestContext.getTenantId() == tenantId) {
            executor()
        } else {
            runWithTenantId(tenantId) { executor() }
        }
    }

    private fun doEvaluate(tenantId: Long, membershipId: Long, username: String?) {
        val membership = membershipRepository.findMembershipById(membershipId) ?: return
        val spaceId = membership.spaceId ?: 0L
        val resolvedUsername = username ?: membership.username

        val codes = permissionService.getUserPermissions(membershipId).mapNotNull { it.code }.toSet()
        val matchedCombos = DEFAULT_COMBOS.filter { it.codes.all { code -> code in codes } }

        val entries = mutableListOf<RiskProfileService.PermissionSignal>()
        if (matchedCombos.isNotEmpty()) {
            entries += RiskProfileService.PermissionSignal(
                code = MemberRiskLabelEnum.TOXIC_PERMISSIONS.code,
                weight = RiskProfileService.WEIGHT_TOXIC_PERMISSIONS,
                detail = "命中 ${matchedCombos.size} 组危险权限组合：" + matchedCombos.joinToString("；") { it.description }
            )
        }
        val privileged = permissionService.getUserEffectiveRoles(membershipId)
            .any { !it.allPermissionsScope.isNullOrBlank() }
        if (privileged) {
            entries += RiskProfileService.PermissionSignal(
                code = MemberRiskLabelEnum.HIGH_PRIVILEGE.code,
                weight = RiskProfileService.WEIGHT_HIGH_PRIVILEGE,
                detail = "持有全量权限范围角色（system/tenant/space scope）"
            )
        }

        riskProfileService.mergePermissionSignals(tenantId, spaceId, membershipId, resolvedUsername, entries)

        // 标签同步：TOXIC 挂/摘（跃迁时告警），HIGH_PRIVILEGE 挂/摘（不告警）
        val now = OffsetDateTime.now()
        if (matchedCombos.isNotEmpty()) {
            val evidence = jsonMapper.writeValueAsString(
                mapOf(
                    "combos" to matchedCombos.map { it.codes.toList() },
                    "descriptions" to matchedCombos.map { it.description }
                )
            )
            val transitioned = riskLabelRepository.upsertActive(
                RiskLabelEntity(
                    tenantId = tenantId, spaceId = spaceId, membershipId = membershipId,
                    username = resolvedUsername,
                    labelCode = MemberRiskLabelEnum.TOXIC_PERMISSIONS.code,
                    source = RiskProfileService.SOURCE_RULE,
                    reason = entries.first { it.code == MemberRiskLabelEnum.TOXIC_PERMISSIONS.code }.detail,
                    evidence = evidence,
                    active = true
                )
            )
            if (transitioned) {
                securityAlertService.recordToxicPermissionCombination(
                    identityId = membershipId,
                    username = resolvedUsername,
                    detail = "危险权限组合：${resolvedUsername ?: "成员 id=$membershipId"} " +
                        matchedCombos.joinToString("；") { it.description },
                    severity = "high",
                    tenantId = tenantId
                )
            }
        } else {
            riskLabelRepository.deactivate(tenantId, membershipId, MemberRiskLabelEnum.TOXIC_PERMISSIONS.code)
        }

        if (privileged) {
            riskLabelRepository.upsertActive(
                RiskLabelEntity(
                    tenantId = tenantId, spaceId = spaceId, membershipId = membershipId,
                    username = resolvedUsername,
                    labelCode = MemberRiskLabelEnum.HIGH_PRIVILEGE.code,
                    source = RiskProfileService.SOURCE_RULE,
                    reason = "持有全量权限范围角色",
                    evidence = null,
                    active = true
                )
            )
        } else {
            riskLabelRepository.deactivate(tenantId, membershipId, MemberRiskLabelEnum.HIGH_PRIVILEGE.code)
        }
    }

    /** 危险权限组合规则（内置默认集；codes 为 authz_permissions.code 真实种子码） */
    data class ToxicRule(val codes: Set<String>, val description: String)

    companion object {
        /** 内置危险组合默认集（后续可扩展为租户级可配置规则表） */
        val DEFAULT_COMBOS: List<ToxicRule> = listOf(
            ToxicRule(
                setOf("tenant:user:delete", "tenant:role:assign"),
                "删除用户 + 授予角色（可删号灭迹并扩散授权）"
            ),
            ToxicRule(
                setOf("tenant:role:assign", "tenant:role:update"),
                "授予角色 + 修改角色（可自我提权闭环）"
            ),
            ToxicRule(
                setOf("tenant:permission:update", "tenant:role:assign"),
                "修改权限 + 授予角色（可自我提权闭环）"
            ),
            ToxicRule(
                setOf("tenant:sessions:revoke", "tenant:settings:update"),
                "强制下线 + 修改租户设置（可锁号并改安全配置）"
            )
        )
    }
}
