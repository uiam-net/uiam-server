package net.uiam.agent.broker

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.ApplicationEventPublisher
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.entity.AgentTemplateEntity
import net.uiam.agent.domain.enums.AgentAutonomyLevel
import net.uiam.agent.domain.event.AgentLifecycleEvent
import net.uiam.agent.domain.model.AgentBoundary
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.authn.domain.model.AgentBrokerPolicy
import net.uiam.authz.service.IRoleService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.TenantQuotaTypeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantQuotaService
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.time.OffsetDateTime

/**
 * Broker 托管型数字员工（PLATFORM_HOSTED）生命周期服务（Batch 2A）。
 *
 * 面向多租户编排平台（如 外部编排平台）：允许单一受信任 Broker M2M Client
 * 在租户内轻量幂等登记/更新/退役成百上千个动态数字员工（ExpertPreset / Workflow），
 * 不为每个数字员工创建独立 OAuth Client 与 RSA 密钥对，同时保留原生 AGENT membership、
 * 组织树挂载、RBAC 角色、模板护栏、自主度分级与秒级 CAEP Kill Switch 全套能力。
 */
@Service
@Transactional(rollbackFor = [Exception::class])
open class BrokerAgentService(
    private val agentIdentityRepository: AgentIdentityRepository,
    private val agentTemplateRepository: AgentTemplateRepository,
    private val membershipRepository: MembershipRepository,
    private val roleServiceProvider: ObjectProvider<IRoleService>? = null,
    private val quotaServiceProvider: ObjectProvider<ITenantQuotaService>? = null,
    private val eventPublisherProvider: ObjectProvider<ApplicationEventPublisher>? = null
) {
    private val logger = LoggerFactory.getLogger(BrokerAgentService::class.java)

    data class VerifiedBroker(
        val app: AgentIdentityRepository.BrokerApplicationRecord,
        val policy: AgentBrokerPolicy
    )

    open fun upsert(externalAgentId: String, req: BrokerAgentUpsertReq): BrokerAgentResp {
        val normalizedExternalId = externalAgentId.trim()
        throwError(should = normalizedExternalId.isEmpty(), errorCode = ErrorCodeEnum.VALIDATION_ERROR, "external_agent_id 不能为空")
        throwError(should = normalizedExternalId.length > 128, errorCode = ErrorCodeEnum.VALIDATION_ERROR, "external_agent_id 长度不能超过 128")

        val tenantId = RequestContext.requireTenantId()
        val broker = requireVerifiedBroker()

        val existing = agentIdentityRepository.findByBrokerAndExternalId(tenantId, broker.app.id, normalizedExternalId)
        if (existing != null) {
            return updateExistingHostedAgent(tenantId, broker, existing, req)
        }
        return createHostedAgent(tenantId, broker, normalizedExternalId, req)
    }

    @Transactional(readOnly = true)
    open fun get(externalAgentId: String): BrokerAgentResp {
        val normalizedExternalId = externalAgentId.trim()
        throwError(should = normalizedExternalId.isEmpty(), errorCode = ErrorCodeEnum.VALIDATION_ERROR, "external_agent_id 不能为空")

        val tenantId = RequestContext.requireTenantId()
        val broker = requireVerifiedBroker()
        val existing = agentIdentityRepository.findByBrokerAndExternalId(tenantId, broker.app.id, normalizedExternalId)
            ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "托管型数字员工不存在: $normalizedExternalId")
        return toResp(existing, created = false)
    }

    open fun retire(externalAgentId: String): BrokerAgentRetireResp {
        val normalizedExternalId = externalAgentId.trim()
        throwError(should = normalizedExternalId.isEmpty(), errorCode = ErrorCodeEnum.VALIDATION_ERROR, "external_agent_id 不能为空")

        val tenantId = RequestContext.requireTenantId()
        val broker = requireVerifiedBroker()
        val existing = agentIdentityRepository.findByBrokerAndExternalId(tenantId, broker.app.id, normalizedExternalId)
            ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "托管型数字员工不存在: $normalizedExternalId")

        if (existing.lifecycleStatus != AgentIdentityEntity.LIFECYCLE_RETIRED) {
            existing.lifecycleStatus = AgentIdentityEntity.LIFECYCLE_RETIRED
            existing.updatedAt = OffsetDateTime.now()
            agentIdentityRepository.update(existing)

            val membershipId = agentIdentityRepository.resolveAgentMembershipId(existing)
            if (membershipId != null) {
                membershipRepository.findMembershipById(membershipId)?.let { mem ->
                    mem.status = MembershipEntity.STATUS_DISABLED
                    membershipRepository.updateMembership(mem)
                }
            }
            publishLifecycle(existing, "agent.retired")
            logger.info(
                "Broker 退役托管型数字员工: tenantId={}, brokerClientId={}, externalAgentId={}, agentUuid={}",
                tenantId, broker.app.clientId, normalizedExternalId, existing.uuid
            )
        }

        return BrokerAgentRetireResp(
            agentUuid = existing.uuid.orEmpty(),
            externalAgentId = normalizedExternalId,
            lifecycleStatus = AgentIdentityEntity.LIFECYCLE_RETIRED,
            retired = true
        )
    }

    private fun createHostedAgent(
        tenantId: Long,
        broker: VerifiedBroker,
        externalAgentId: String,
        req: BrokerAgentUpsertReq
    ): BrokerAgentResp {
        val currentCount = agentIdentityRepository.countActiveHostedByBroker(tenantId, broker.app.id)
        if (currentCount >= broker.policy.maxHostedAgentsPerTenant) {
            throwError(
                ErrorCodeEnum.QUOTA_EXCEEDED,
                "托管数字员工数量已达 Broker 上限: ${broker.policy.maxHostedAgentsPerTenant}"
            )
        }
        runCatching { quotaServiceProvider?.ifAvailable }.getOrNull()
            ?.checkQuotaOrThrow(tenantId, TenantQuotaTypeEnum.AGENT)

        val template = resolveOptionalTemplate(tenantId, req.templateUuid, req.templateCode)
        val spaceId = resolveSpaceId(tenantId, req.spaceUuid)
        val ownerTeamId = req.ownerTeamUuid?.trim()?.takeIf { it.isNotEmpty() }?.let { teamUuid ->
            agentIdentityRepository.ownerTeamIdByUuid(teamUuid)
                ?: throwError(ErrorCodeEnum.AGENT_OWNER_REQUIRED, "owner 团队不存在: $teamUuid")
        }
        val ownerUserId = req.ownerUserUuid?.trim()?.takeIf { it.isNotEmpty() }?.let { userUuid ->
            agentIdentityRepository.ownerUserIdByUuid(userUuid)
                ?: throwError(ErrorCodeEnum.AGENT_OWNER_REQUIRED, "owner 用户不存在: $userUuid")
        }

        val resolvedAutonomy = req.autonomyLevel?.let { raw ->
            AgentAutonomyLevel.fromCodeOrNull(raw)?.code
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法自主度分级: $raw")
        } ?: AgentAutonomyLevel.normalizeOrDefault(template?.defaultAutonomyLevel).code

        val ttlOverride = req.maxTokenTtlOverride?.also { ttl ->
            if (ttl <= 0) throwError(ErrorCodeEnum.VALIDATION_ERROR, "max_token_ttl_override 必须大于 0")
        }
        val boundaryOverrideJson = req.boundaryOverride?.takeIf { it.isNotEmpty() }?.let {
            JacksonUtils.convertJsonStr(it)
        }

        val agentUuid = UuidUtils.generateV7()
        val resolvedCode = normalizeAgentCode(req.agentCode, externalAgentId, agentUuid)
        val resolvedExternalSystem = req.externalAgentSystem?.trim()?.takeIf { it.isNotEmpty() }
            ?: broker.app.clientId.take(32)

        // 原生创建 member_type=AGENT 的 membership（不建独立 authn_applications，零 OAuth 密钥对开销）
        val agentMembership = MembershipEntity(
            tenantId = tenantId,
            spaceId = spaceId,
            username = "ag-${agentUuid.replace("-", "").takeLast(16)}",
            displayName = req.displayName.trim().take(100),
            memberType = MembershipEntity.MEMBER_TYPE_AGENT,
            applicationId = null,
            identityId = null,
            status = MembershipEntity.STATUS_ACTIVE,
            isPrimary = false
        )
        membershipRepository.insertMembership(agentMembership)
        val membershipId = agentMembership.id
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "创建托管数字员工 membership 失败")

        // 模板角色 → AGENT membership（subject_type=MACHINE）
        val roleSvc = runCatching { roleServiceProvider?.ifAvailable }.getOrNull()
        val actorId = RequestContext.getUserId() ?: 0L
        if (roleSvc != null && template != null) {
            parseLongList(template.roleIds).forEach { roleId ->
                roleSvc.assignToMachine(membershipId, roleId, actorId, null)
            }
        }

        // 原生入组织树（ADR-1）
        if (ownerTeamId != null) {
            agentIdentityRepository.upsertPrimaryOrgRelation(tenantId, spaceId, ownerTeamId, membershipId)
        }

        val now = OffsetDateTime.now()
        val entity = AgentIdentityEntity(
            id = agentIdentityRepository.nextId(),
            uuid = agentUuid,
            tenantId = tenantId,
            spaceId = spaceId,
            applicationId = null,
            hostingMode = AgentIdentityEntity.HOSTING_PLATFORM_HOSTED,
            brokerApplicationId = broker.app.id,
            membershipId = membershipId,
            aic = null,
            aicStatus = AgentIdentityEntity.STATUS_PENDING,
            source = AgentIdentityEntity.SOURCE_REGISTRY,
            displayName = req.displayName.trim(),
            description = req.description,
            templateId = template?.id,
            ownerTeamId = ownerTeamId,
            ownerUserId = ownerUserId,
            lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE,
            allowDelegation = req.allowDelegation ?: template?.allowDelegation ?: true,
            maxDelegationDepth = req.maxDelegationDepth?.coerceIn(1, 3) ?: template?.maxDelegationDepth,
            externalAgentSystem = resolvedExternalSystem,
            externalAgentId = externalAgentId,
            agentCode = resolvedCode,
            autonomyLevel = resolvedAutonomy,
            boundaryOverride = boundaryOverrideJson,
            maxTokenTtlOverride = ttlOverride,
            createdBy = actorId.takeIf { it > 0L },
            updatedBy = actorId.takeIf { it > 0L },
            createdAt = now,
            updatedAt = now
        )
        agentIdentityRepository.insert(entity)
        publishLifecycle(entity, "agent.created")

        logger.info(
            "Broker 登记托管型数字员工: tenantId={}, spaceId={}, brokerClientId={}, externalAgentId={}, agentUuid={}, autonomy={}",
            tenantId, spaceId, broker.app.clientId, externalAgentId, agentUuid, resolvedAutonomy
        )
        return toResp(entity, created = true)
    }

    private fun updateExistingHostedAgent(
        tenantId: Long,
        broker: VerifiedBroker,
        existing: AgentIdentityEntity,
        req: BrokerAgentUpsertReq
    ): BrokerAgentResp {
        if (existing.lifecycleStatus == AgentIdentityEntity.LIFECYCLE_RETIRED) {
            throwError(
                ErrorCodeEnum.AGENT_EXTERNAL_MAPPING_CONFLICT,
                "外部映射已绑定至已退役 Agent: ${existing.uuid}"
            )
        }

        existing.displayName = req.displayName.trim()
        if (req.description != null) {
            existing.description = req.description
        }

        // 只严不宽：绝不覆盖管理员/风控施加的 SUSPENDED/ORPHANED 状态，也绝不提升自主度
        if (!req.autonomyLevel.isNullOrBlank()) {
            val requested = AgentAutonomyLevel.fromCodeOrNull(req.autonomyLevel)
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法自主度分级: ${req.autonomyLevel}")
            val current = AgentAutonomyLevel.normalizeOrDefault(existing.autonomyLevel)
            if (requested.rank < current.rank) {
                existing.autonomyLevel = requested.code
            }
        }

        // 只严不宽：allowDelegation 只能从 true 收紧为 false
        if (req.allowDelegation == false) {
            existing.allowDelegation = false
        }

        // 只严不宽：maxDelegationDepth 只能收紧
        req.maxDelegationDepth?.coerceIn(1, 3)?.let { requestedDepth ->
            val currentDepth = existing.maxDelegationDepth
            existing.maxDelegationDepth = if (currentDepth == null) requestedDepth else minOf(currentDepth, requestedDepth)
        }

        // 只严不宽：maxTokenTtlOverride 只能更短
        req.maxTokenTtlOverride?.let { requestedTtl ->
            if (requestedTtl <= 0) throwError(ErrorCodeEnum.VALIDATION_ERROR, "max_token_ttl_override 必须大于 0")
            val currentTtl = existing.maxTokenTtlOverride
            existing.maxTokenTtlOverride = if (currentTtl == null) requestedTtl else minOf(currentTtl, requestedTtl)
        }

        // 只严不宽：boundaryOverride 合并收紧
        if (!req.boundaryOverride.isNullOrEmpty()) {
            val merged = AgentBoundary.mergeTighter(
                AgentBoundary.fromJson(existing.boundaryOverride),
                AgentBoundary.fromMap(req.boundaryOverride)
            )
            existing.boundaryOverride = JacksonUtils.convertJsonStr(merged.toMap())
        }

        // 归属团队变更 → 同步组织树主部门
        req.ownerTeamUuid?.trim()?.takeIf { it.isNotEmpty() }?.let { teamUuid ->
            val newTeamId = agentIdentityRepository.ownerTeamIdByUuid(teamUuid)
                ?: throwError(ErrorCodeEnum.AGENT_OWNER_REQUIRED, "owner 团队不存在: $teamUuid")
            if (newTeamId != existing.ownerTeamId) {
                existing.ownerTeamId = newTeamId
                val membershipId = agentIdentityRepository.resolveAgentMembershipId(existing)
                if (membershipId != null) {
                    agentIdentityRepository.upsertPrimaryOrgRelation(tenantId, existing.spaceId ?: 0L, newTeamId, membershipId)
                }
            }
        }

        req.ownerUserUuid?.trim()?.takeIf { it.isNotEmpty() }?.let { userUuid ->
            existing.ownerUserId = agentIdentityRepository.ownerUserIdByUuid(userUuid)
                ?: throwError(ErrorCodeEnum.AGENT_OWNER_REQUIRED, "owner 用户不存在: $userUuid")
        }

        existing.updatedAt = OffsetDateTime.now()
        agentIdentityRepository.update(existing)

        logger.debug(
            "Broker 幂等同步托管型数字员工: tenantId={}, brokerClientId={}, externalAgentId={}, agentUuid={}, lifecycle={}, autonomy={}",
            tenantId, broker.app.clientId, existing.externalAgentId, existing.uuid, existing.lifecycleStatus, existing.autonomyLevel
        )
        return toResp(existing, created = false)
    }

    /** 校验调用方为开启了 agent_broker_policy.enabled=true 的受信任平台 M2M Client（fail-closed）。 */
    internal fun requireVerifiedBroker(): VerifiedBroker {
        val auth = SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "未认证的 Broker 请求")
        val jwt = auth.token
        val clientId = jwt.claims["client_id"]?.toString()?.takeIf { it.isNotBlank() }
            ?: jwt.claims["azp"]?.toString()?.takeIf { it.isNotBlank() }
            ?: jwt.subject?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.ACCESS_DENIED, "令牌缺少客户端标识，禁止访问 Broker API")

        val app = agentIdentityRepository.findBrokerApplicationByClientId(clientId)
            ?: throwError(ErrorCodeEnum.ACCESS_DENIED, "客户端未注册或无 Broker 权限: $clientId")
        val metadata = app.customClientMetadata
            ?.takeIf { it.isNotBlank() }
            ?.let { raw -> runCatching { JacksonUtils.parseMap(raw) }.getOrNull() }
        val policy = AgentBrokerPolicy.fromMetadata(metadata)
            ?: throwError(ErrorCodeEnum.ACCESS_DENIED, "客户端未开启 agent_broker_policy: $clientId")
        return VerifiedBroker(app = app, policy = policy)
    }

    private fun resolveOptionalTemplate(
        tenantId: Long,
        templateUuid: String?,
        templateCode: String?
    ): AgentTemplateEntity? {
        val uuid = templateUuid?.trim()?.takeIf { it.isNotEmpty() }
        val code = templateCode?.trim()?.takeIf { it.isNotEmpty() }
        val template = when {
            uuid != null -> agentTemplateRepository.findByUuid(uuid)
                ?: throwError(ErrorCodeEnum.AGENT_TEMPLATE_NOT_FOUND, "模板不存在: $uuid")
            code != null -> (agentTemplateRepository.findByCode(tenantId, code, null)
                ?: agentTemplateRepository.findByCode(0L, code, null))
                ?: throwError(ErrorCodeEnum.AGENT_TEMPLATE_NOT_FOUND, "模板不存在: $code")
            else -> return null
        }
        throwError(should = template.status != 1, errorCode = ErrorCodeEnum.AGENT_TEMPLATE_NOT_FOUND, "模板已停用: ${template.code}")
        return template
    }

    private fun resolveSpaceId(tenantId: Long, spaceUuid: String?): Long {
        val explicit = spaceUuid?.trim()?.takeIf { it.isNotEmpty() }
        if (explicit != null) {
            return agentIdentityRepository.resolveSpaceId(tenantId, explicit)
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "归属空间不存在或已禁用: $explicit")
        }
        val ctxSpace = RequestContext.getSpaceId()?.takeIf { it > 0L }
        if (ctxSpace != null) return ctxSpace
        return agentIdentityRepository.findDefaultSpaceId(tenantId)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户无可用空间，请显式传入 space_uuid")
    }

    private fun normalizeAgentCode(rawCode: String?, externalAgentId: String, agentUuid: String): String {
        val candidate = rawCode?.trim()?.takeIf { it.isNotEmpty() }
            ?: "hosted-${externalAgentId.replace(Regex("[^A-Za-z0-9_-]"), "-").take(40)}"
        return candidate.take(64).ifBlank { "hosted-${agentUuid.takeLast(12)}" }
    }

    private fun parseLongList(rawJson: String?): List<Long> {
        if (rawJson.isNullOrBlank()) return emptyList()
        val trimmed = rawJson.trim().removePrefix("[").removeSuffix("]")
        if (trimmed.isBlank()) return emptyList()
        return trimmed.split(",").mapNotNull { it.trim().trim('"').toLongOrNull() }
    }

    private fun publishLifecycle(entity: AgentIdentityEntity, eventType: String) {
        val publisher = runCatching { eventPublisherProvider?.ifAvailable }.getOrNull() ?: return
        publisher.publishEvent(
            AgentLifecycleEvent(
                eventType = eventType,
                agentId = entity.uuid.orEmpty(),
                agentCode = entity.agentCode,
                tenantId = entity.tenantId ?: 0L,
                tenantCode = RequestContext.getTenantCode().takeIf { it.isNotBlank() },
                spaceId = entity.spaceId ?: 0L,
                ownerTeamUuid = entity.ownerTeamId?.let(agentIdentityRepository::ownerTeamUuidById),
                ownerUserUuid = entity.ownerUserId?.let(agentIdentityRepository::ownerUserUuidById)
            )
        )
    }

    private fun toResp(entity: AgentIdentityEntity, created: Boolean): BrokerAgentResp {
        val templateUuid = entity.templateId?.let { id ->
            runCatching { agentTemplateRepository.findById(id)?.uuid }.getOrNull()
        }
        return BrokerAgentResp(
            agentUuid = entity.uuid.orEmpty(),
            externalAgentId = entity.externalAgentId.orEmpty(),
            externalAgentSystem = entity.externalAgentSystem,
            agentCode = entity.agentCode,
            displayName = entity.displayName,
            description = entity.description,
            hostingMode = entity.hostingMode ?: AgentIdentityEntity.HOSTING_PLATFORM_HOSTED,
            lifecycleStatus = entity.lifecycleStatus ?: AgentIdentityEntity.LIFECYCLE_ACTIVE,
            autonomyLevel = entity.autonomyLevel ?: AgentAutonomyLevel.DEFAULT.code,
            allowDelegation = entity.allowDelegation ?: true,
            maxDelegationDepth = entity.maxDelegationDepth,
            spaceUuid = entity.spaceId?.let(agentIdentityRepository::spaceUuidById),
            templateUuid = templateUuid,
            membershipUuid = entity.membershipId?.let(agentIdentityRepository::findMembershipUuidById),
            ownerUserUuid = entity.ownerUserId?.let(agentIdentityRepository::ownerUserUuidById),
            ownerTeamUuid = entity.ownerTeamId?.let(agentIdentityRepository::ownerTeamUuidById),
            created = created,
            updatedAt = entity.updatedAt
        )
    }
}
