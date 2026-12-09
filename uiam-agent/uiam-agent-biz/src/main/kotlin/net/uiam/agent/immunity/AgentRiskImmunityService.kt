package net.uiam.agent.immunity

import org.jooq.DSLContext
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.event.AgentLifecycleEvent
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.security.AgentGuardCacheInvalidator
import net.uiam.agent.service.IAgentService
import net.uiam.audit.search.AuditLogRsqlFilterAdapter
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.AuthzPermissions
import net.uiam.db.tables.AuthzRolePermissions
import net.uiam.db.tables.AuthzSubjectRoles
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

data class AgentRiskInterventionReq(
    val riskLevel: String = "MEDIUM",
    val signalType: String = "ANOMALOUS_BEHAVIOR",
    val reason: String? = null
)

data class AgentRiskInterventionResp(
    val agentId: String,
    val riskLevel: String,
    val actionTaken: String,
    val previousAutonomyLevel: String,
    val currentAutonomyLevel: String,
    val previousLifecycleStatus: String,
    val currentLifecycleStatus: String,
    val caepSignaled: Boolean
)

data class AgentLeastPrivilegeResp(
    val agentId: String,
    val agentCode: String,
    val currentAutonomyLevel: String,
    val recommendedAutonomyLevel: String,
    val unusedPermissions: List<String>,
    val summary: String
)

/**
 * 确定性分级自动免疫闭环与最小权限收敛建议服务（ADR-7）。
 *
 * - 中风险（MEDIUM）：自动降级自主度（L3→L2→L1→L0）+ 发布 `agent.autonomy-downgraded`（附 CAEP 信号）；
 * - 高危/严重（HIGH/CRITICAL）：自动 SUSPEND 熔断 + 驱逐守卫缓存 + 发布 `agent.suspended`（附 CAEP 断流信号）。
 */
@Service
open class AgentRiskImmunityService(
    private val agentIdentityRepository: AgentIdentityRepository,
    private val eventPublisher: ApplicationEventPublisher,
    private val guardCacheInvalidator: AgentGuardCacheInvalidator? = null,
    private val toolAuthzRepositoryProvider: ObjectProvider<OutboundToolAuthzRepository>? = null,
    private val auditLogServiceProvider: ObjectProvider<IAuditLogService>? = null,
    private val agentServiceProvider: ObjectProvider<IAgentService>? = null,
    private val dslProvider: ObjectProvider<DSLContext>? = null
) {
    @Transactional
    open fun intervene(tenantId: Long, agentUuid: String, req: AgentRiskInterventionReq): AgentRiskInterventionResp {
        val agent = agentIdentityRepository.findByUuid(agentUuid)
            ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "数字员工不存在: $agentUuid")
        if (agent.tenantId != tenantId) {
            throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "数字员工不存在: $agentUuid")
        }

        val prevAutonomy = agent.autonomyLevel ?: "L1_SUPERVISED"
        val prevStatus = agent.lifecycleStatus ?: AgentIdentityEntity.LIFECYCLE_ACTIVE
        val level = req.riskLevel.trim().uppercase()

        return when (level) {
            "HIGH", "CRITICAL" -> {
                val agentSvc = runCatching { agentServiceProvider?.ifAvailable }.getOrNull()
                if (agentSvc != null && !agent.uuid.isNullOrBlank()) {
                    // 走完整 suspend 闭环：停用 OAuth 应用 + 撤销存量令牌 + 驱逐守卫缓存 + 发布 agent.suspended（附签名 CAEP）
                    runCatching { agentSvc.suspend(agent.uuid!!) }.onFailure {
                        agent.lifecycleStatus = AgentIdentityEntity.LIFECYCLE_SUSPENDED
                        agent.updatedAt = OffsetDateTime.now()
                        agentIdentityRepository.update(agent)
                        evictGuard(agent)
                        publishEvent(agent, "agent.suspended")
                    }
                } else {
                    agent.lifecycleStatus = AgentIdentityEntity.LIFECYCLE_SUSPENDED
                    agent.updatedAt = OffsetDateTime.now()
                    agentIdentityRepository.update(agent)
                    evictGuard(agent)
                    publishEvent(agent, "agent.suspended")
                }
                AgentRiskInterventionResp(
                    agentId = agent.uuid ?: agentUuid,
                    riskLevel = level,
                    actionTaken = "SUSPEND_AND_REVOKE_CAEP",
                    previousAutonomyLevel = prevAutonomy,
                    currentAutonomyLevel = prevAutonomy,
                    previousLifecycleStatus = prevStatus,
                    currentLifecycleStatus = AgentIdentityEntity.LIFECYCLE_SUSPENDED,
                    caepSignaled = true
                )
            }
            "MEDIUM" -> {
                val nextAutonomy = stepDownAutonomy(prevAutonomy)
                agent.autonomyLevel = nextAutonomy
                agent.updatedAt = OffsetDateTime.now()
                agentIdentityRepository.update(agent)
                evictGuard(agent)
                publishEvent(agent, "agent.autonomy-downgraded")
                AgentRiskInterventionResp(
                    agentId = agent.uuid ?: agentUuid,
                    riskLevel = level,
                    actionTaken = "DOWNGRADE_AUTONOMY",
                    previousAutonomyLevel = prevAutonomy,
                    currentAutonomyLevel = nextAutonomy,
                    previousLifecycleStatus = prevStatus,
                    currentLifecycleStatus = prevStatus,
                    caepSignaled = true
                )
            }
            else -> AgentRiskInterventionResp(
                agentId = agent.uuid ?: agentUuid,
                riskLevel = level,
                actionTaken = "OBSERVE_ONLY",
                previousAutonomyLevel = prevAutonomy,
                currentAutonomyLevel = prevAutonomy,
                previousLifecycleStatus = prevStatus,
                currentLifecycleStatus = prevStatus,
                caepSignaled = false
            )
        }
    }

    open fun recommendLeastPrivilege(
        tenantId: Long,
        agentUuid: String,
        grantedPermissions: List<String> = emptyList(),
        observedPermissions: Set<String> = emptySet()
    ): AgentLeastPrivilegeResp {
        val agent = agentIdentityRepository.findByUuid(agentUuid)
            ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "数字员工不存在: $agentUuid")
        if (agent.tenantId != tenantId) {
            throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "数字员工不存在: $agentUuid")
        }
        val currentAutonomy = agent.autonomyLevel ?: "L1_SUPERVISED"
        val effectiveGranted = grantedPermissions.ifEmpty {
            val saMembershipId = agent.applicationId?.let(agentIdentityRepository::findServiceAccountMembershipIdByApplicationId)
            loadAgentMachinePermissions(tenantId, saMembershipId)
        }
        val effectiveObserved = observedPermissions.ifEmpty {
            loadObservedPermissionsFromAudit(agent)
        }
        val unused = effectiveGranted.filter { it !in effectiveObserved }
        val recommendedAutonomy = if (unused.size >= 5 && currentAutonomy == "L3_AUTONOMOUS") {
            "L2_BOUNDED"
        } else {
            currentAutonomy
        }
        val summary = if (unused.isEmpty()) {
            "当前权限集与近期运行轨迹高度收敛，无需额外裁剪。"
        } else {
            "发现 ${unused.size} 项近期未使用的冗余权限，建议按最小权限原则回收。"
        }
        return AgentLeastPrivilegeResp(
            agentId = agent.uuid ?: agentUuid,
            agentCode = agent.agentCode ?: "",
            currentAutonomyLevel = currentAutonomy,
            recommendedAutonomyLevel = recommendedAutonomy,
            unusedPermissions = unused,
            summary = summary
        )
    }

    private fun loadAgentMachinePermissions(tenantId: Long, saMembershipId: Long?): List<String> {
        if (saMembershipId == null) return emptyList()
        val jooq = runCatching { dslProvider?.ifAvailable }.getOrNull()
        if (jooq != null) {
            return runCatching {
                runWithoutTenantFilter {
                    val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
                    val rp = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS
                    val p = AuthzPermissions.AUTHZ_PERMISSIONS
                    jooq.selectDistinct(p.CODE)
                        .from(sr)
                        .join(rp).on(rp.ROLE_ID.eq(sr.ROLE_ID))
                        .join(p).on(p.ID.eq(rp.PERMISSION_ID))
                        .where(sr.SUBJECT_ID.eq(saMembershipId))
                        .and(sr.SUBJECT_TYPE.eq("MACHINE"))
                        .and(sr.TENANT_ID.eq(tenantId))
                        .and(sr.DELETED_AT.isNull)
                        .and(sr.EXPIRES_AT.isNull.or(sr.EXPIRES_AT.gt(LocalDateTime.now(ZoneOffset.UTC))))
                        .and(rp.DELETED_AT.isNull)
                        .and(p.DELETED_AT.isNull)
                        .and(p.STATUS.eq(1.toShort()))
                        .fetch(p.CODE)
                        .filterNotNull()
                }
            }.getOrDefault(emptyList())
        }
        return runCatching {
            toolAuthzRepositoryProvider?.ifAvailable?.findPermissionCodesByMembership(tenantId, saMembershipId)?.toList()
        }.getOrNull() ?: emptyList()
    }

    private fun loadObservedPermissionsFromAudit(agent: AgentIdentityEntity): Set<String> {
        val auditSvc = runCatching { auditLogServiceProvider?.ifAvailable }.getOrNull() ?: return emptySet()
        val appId = agent.applicationId ?: return emptySet()
        val clientId = agentIdentityRepository.findClientIdByApplicationId(appId)
            ?.filter { it.isLetterOrDigit() || it == '-' || it == '.' || it == '_' }
            ?.takeIf { it.isNotBlank() }
            ?: return emptySet()
        val extra = runCatching {
            AuditLogRsqlFilterAdapter.parse("username=='$clientId'") { null }
        }.getOrNull()
        val page = runCatching {
            auditSvc.queryPageByFilter(
                tenantCode = RequestContext.getTenantCode().ifBlank { null },
                extraCondition = extra,
                orderBy = AuditLogRsqlFilterAdapter.sort(null),
                pageNum = 1,
                pageSize = 200
            )
        }.getOrNull() ?: return emptySet()
        return page.data.mapNotNull { it.targetName?.takeIf { name -> name.isNotBlank() } }.toSet()
    }

    private fun stepDownAutonomy(current: String): String = when (current.uppercase()) {
        "L3_AUTONOMOUS" -> "L2_BOUNDED"
        "L2_BOUNDED" -> "L1_SUPERVISED"
        else -> "L0_READONLY"
    }

    private fun evictGuard(agent: AgentIdentityEntity) {
        agent.applicationId?.let { appId ->
            agentIdentityRepository.findClientIdByApplicationId(appId)?.let { guardCacheInvalidator?.evict(it) }
        }
    }

    private fun publishEvent(agent: AgentIdentityEntity, eventType: String) {
        eventPublisher.publishEvent(
            AgentLifecycleEvent(
                eventType = eventType,
                agentId = agent.uuid ?: "",
                agentCode = agent.agentCode,
                tenantId = agent.tenantId ?: 0L,
                tenantCode = null,
                spaceId = agent.spaceId ?: 0L,
                ownerTeamUuid = agent.ownerTeamId?.let(agentIdentityRepository::ownerTeamUuidById),
                ownerUserUuid = agent.ownerUserId?.let(agentIdentityRepository::ownerUserUuidById)
            )
        )
    }
}
