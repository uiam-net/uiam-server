package net.uiam.agent.service.impl

import org.jooq.Condition
import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.entity.AgentTemplateEntity
import net.uiam.agent.domain.enums.AgentAutonomyLevel
import net.uiam.agent.domain.event.AgentLifecycleEvent
import net.uiam.agent.domain.model.AgentBoundary
import net.uiam.agent.domain.ref.AgentTemplateRef
import net.uiam.agent.domain.ref.AicRef
import net.uiam.agent.domain.ref.ExternalAgentRef
import net.uiam.agent.domain.ref.OwnerRef
import net.uiam.agent.domain.req.AgentInstantiateReq
import net.uiam.agent.domain.req.AgentUpdateReq
import net.uiam.agent.domain.resp.AgentCredentialResp
import net.uiam.agent.domain.resp.AgentInstantiateResp
import net.uiam.agent.domain.resp.AgentResp
import net.uiam.agent.identity.aic.AicCodec
import net.uiam.agent.identity.aic.AicStructureResult
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.search.AgentRsqlFilterAdapter
import net.uiam.agent.security.AgentGuardCacheInvalidator
import net.uiam.agent.service.IAgentService
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationSecretRotateReq
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IApplicationSecretService
import net.uiam.authz.service.IRoleService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.TenantQuotaTypeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantQuotaService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.time.OffsetDateTime

/**
 * Agent 主体服务实现（P6 实例化四件套 + 生命周期状态机）
 *
 * 实例化：一个事务内完成：模板读取（系统内置 tenant_id=0 全租户可实例化）→ 租户数字员工
 * 配额校验 → owner 团队/用户 uuid 解析 → M2M OAuth 应用创建（应用侧自动建
 * `sa-{clientId}` SA membership）→ 模板角色逐个指派到 MACHINE 主体（subject_id =
 * SA membership id）→ 外部映射冲突预检 → Agent 治理登记行落库 → `agent.created`
 * 生命周期事件发布（Webhook 监听器 Task 9 落地，发布本身是惰性的）。
 *
 * 生命周期状态机（Task 8 撤销矩阵，brief 为权威）：
 * - suspend：ACTIVE|ORPHANED → SUSPENDED，联动 suspendApplication（吊销全部
 *   token + 停用底层应用一体）；
 * - activate：SUSPENDED → ACTIVE，联动 activateApplication；ORPHANED 须先
 *   transferOwner；
 * - retire：非 RETIRED → RETIRED（终态），联动 suspendApplication + 停 SA
 *   membership（缓存逐出 + 非 ACTIVE 存量 token 吊销）；
 * - transferOwner：任意状态可用（ORPHANED 唯一出口 → ACTIVE + 激活应用）；
 * - rotateCredentials：resetSecret 单密钥轮换（双密钥轮换留 P8）；
 * - syncFromAic（[AgentLifecycleLink] 桥接）：REVOKED → RETIRED 全联动，
 *   SUSPENDED/REJECTED → SUSPENDED，REGISTERED/PENDING 不变更。
 *
 * 安全红线：一次性明文 secret 只存在于响应对象中——绝不落日志、审计或事件对象。
 *
 * 管理面读侧（Task 11 /admv1/agents）：getByUuid / pageByFilter（RSQL 白名单
 * 经 [AgentRsqlFilterAdapter]，owner.* 过滤延后 P8 裁决 R4）与治理元数据
 * update（仅 display_name/description/agent_code，撞码 30039）；生命周期操作
 * 返回流转后的 AgentResp（关联 uuid 由内部 id 反解，N+1 由 P8 优化）。
 *
 * JSON 列（模板 role_ids/scopes）保持原始 JSON 文本存储、在 service 层解析
 * （与 AgentTemplateServiceImpl 同裁定，仓储不解析 JSON）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@Service
@Transactional(rollbackFor = [Exception::class])
open class AgentServiceImpl(
    private val agentTemplateRepository: AgentTemplateRepository,
    private val agentIdentityRepository: AgentIdentityRepository,
    private val applicationAdminService: IApplicationAdminService,
    private val roleService: IRoleService,
    private val quotaService: ITenantQuotaService,
    private val eventPublisher: ApplicationEventPublisher,
    private val tenantRepository: TenantRepository,
    // 停用 SA membership 联动（core-biz 既有接口，含缓存逐出与存量 token 吊销）；
    // 可空保旧单测 6 参构造编译，Spring 上下文中由 MembershipBaseServiceImpl 注入
    private val membershipBaseService: IMembershipBaseService? = null,
    private val applicationSecretService: IApplicationSecretService? = null,
    private val guardCacheInvalidator: AgentGuardCacheInvalidator? = null
) : IAgentService, AgentLifecycleLink {

    private val logger = LoggerFactory.getLogger(AgentServiceImpl::class.java)

    @Transactional(rollbackFor = [Exception::class])
    override fun instantiate(req: AgentInstantiateReq): AgentInstantiateResp {
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")

        // ⓪ 外部映射幂等前置检查（2A）：同 (tenant, external_agent_system, external_agent_id)
        // 重试时直接返回既有非退役实例（clientSecret = null 防泄露），不扣配额不重建应用；
        // 已退役行或显式传入不同 agentCode 视为真冲突，报 30038。
        val normalizedExternalSystem = req.externalAgentId?.takeIf { it.isNotBlank() }?.let {
            req.externalAgentSystem?.takeIf { s -> s.isNotBlank() } ?: DEFAULT_EXTERNAL_SYSTEM
        }
        val normalizedExternalId = req.externalAgentId?.takeIf { it.isNotBlank() }
        if (normalizedExternalSystem != null && normalizedExternalId != null) {
            agentIdentityRepository.findByExternalMapping(tenantId, normalizedExternalSystem, normalizedExternalId)?.let { existing ->
                if (existing.lifecycleStatus == AgentIdentityEntity.LIFECYCLE_RETIRED) {
                    throwError(
                        ErrorCodeEnum.AGENT_EXTERNAL_MAPPING_CONFLICT,
                        "外部映射已绑定至已退役 Agent: ${existing.uuid}"
                    )
                }
                val reqCode = req.agentCode?.takeIf { it.isNotBlank() }
                if (reqCode != null && existing.agentCode != null && reqCode != existing.agentCode) {
                    throwError(
                        ErrorCodeEnum.AGENT_EXTERNAL_MAPPING_CONFLICT,
                        "外部映射已绑定不同编码的 Agent: existing=${existing.agentCode}, requested=$reqCode"
                    )
                }
                val existingClientId = existing.applicationId?.let(agentIdentityRepository::applicationClientIdById)
                    ?: ("agent-" + (existing.agentCode ?: existing.uuid?.takeLast(SUFFIX_LENGTH).orEmpty()))
                logger.info(
                    "幂等命中既有 Agent 外部映射: tenantId={}, system={}, externalId={}, agentUuid={}",
                    tenantId, normalizedExternalSystem, normalizedExternalId, existing.uuid
                )
                return AgentInstantiateResp(
                    agent = toRespWithRefs(existing),
                    clientId = existingClientId,
                    clientSecret = null
                )
            }
        }

        // ① 模板（支持 template_uuid 或 template_code 二选一；code 查询租户私有优先，回落 tenant_id=0 系统模板）
        val templateUuid = req.templateUuid?.takeIf { it.isNotBlank() }
        val templateCode = req.templateCode?.takeIf { it.isNotBlank() }
        val template = when {
            templateUuid != null -> agentTemplateRepository.findByUuid(templateUuid)
                ?: throwError(ErrorCodeEnum.AGENT_TEMPLATE_NOT_FOUND, "模板不存在: $templateUuid")
            templateCode != null -> (agentTemplateRepository.findByCode(tenantId, templateCode, req.templateVersion)
                ?: agentTemplateRepository.findByCode(0L, templateCode, req.templateVersion))
                ?: throwError(ErrorCodeEnum.AGENT_TEMPLATE_NOT_FOUND, "模板不存在: $templateCode")
            else -> throwError(ErrorCodeEnum.VALIDATION_ERROR, "template_uuid 与 template_code 至少填写一个")
        }
        throwError(
            should = template.status != 1,
            errorCode = ErrorCodeEnum.AGENT_TEMPLATE_NOT_FOUND,
            "模板已停用: ${template.code}@${template.version}"
        )

        // ② 租户数字员工配额
        quotaService.checkQuotaOrThrow(tenantId, TenantQuotaTypeEnum.AGENT)

        // ③ owner 归属 & Space 强制解析（ADR-1：必须显式归属有效 Space）
        val resolvedSpaceId = resolveMandatorySpaceId(tenantId, req.spaceId)
        val ownerTeamId = req.ownerTeamUuid?.takeIf { it.isNotBlank() }?.let { teamUuid ->
            agentIdentityRepository.ownerTeamIdByUuid(teamUuid)
                ?: throwError(ErrorCodeEnum.AGENT_OWNER_REQUIRED, "owner 团队不存在: $teamUuid")
        }
        val ownerUserId = agentIdentityRepository.ownerUserIdByUuid(req.ownerUserUuid)
            ?: throwError(ErrorCodeEnum.AGENT_OWNER_REQUIRED, "owner 用户不存在: ${req.ownerUserUuid}")

        val resolvedAutonomy = req.autonomyLevel?.let { raw ->
            AgentAutonomyLevel.fromCodeOrNull(raw)?.code
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法自主度分级: $raw")
        } ?: AgentAutonomyLevel.normalizeOrDefault(template.defaultAutonomyLevel).code

        val boundaryOverrideJson = req.boundaryOverride?.takeIf { it.isNotEmpty() }?.let {
            JacksonUtils.convertJsonStr(it)
        }
        val ttlOverride = req.maxTokenTtlOverride?.also { ttl ->
            if (ttl <= 0) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "max_token_ttl_override 必须大于 0")
            }
        }

        // ④ AIC 结构校验（可选字段；validateStructure 返回密封结果，不抛异常）
        req.aic?.let { raw ->
            val result = AicCodec.validateStructure(raw)
            throwError(
                should = result is AicStructureResult.Invalid,
                errorCode = ErrorCodeEnum.VALIDATION_ERROR,
                "AIC 结构非法: ${(result as? AicStructureResult.Invalid)?.reason ?: ""}"
            )
        }

        // 模板 JSON 列解析（service 层职责）
        val roleIds = parseLongList(template.roleIds).orEmpty()
        val scopes = parseStringList(template.scopes).orEmpty().ifEmpty { listOf("openid", "profile") }

        // ⑤ OAuth 载体（M2M：应用侧自动建 sa-{clientId} SA membership；
        // 2A：模板 allowDelegation=true 时同时授予 token-exchange grant）
        val clientId = "agent-" + (req.agentCode ?: nextAgentCodeSuffix())
        val grantTypes = if (template.allowDelegation == true) {
            listOf(GRANT_CLIENT_CREDENTIALS, GRANT_TOKEN_EXCHANGE)
        } else {
            listOf(GRANT_CLIENT_CREDENTIALS)
        }
        val secretResp = applicationAdminService.createApplication(
            tenantId.toString(),
            ApplicationCreateReq(
                code = clientId,
                name = req.displayName ?: req.agentCode ?: clientId,
                description = req.description,
                appType = APP_TYPE_SERVICE,
                redirectUris = emptyList(),
                grantTypes = grantTypes,
                scopes = scopes,
                tokenEndpointAuthMethod = if (template.riskLevel in RISKY_LEVELS) {
                    AUTH_METHOD_PRIVATE_KEY_JWT
                } else {
                    AUTH_METHOD_CLIENT_SECRET_POST
                },
                logoUrl = null,
                homeUrl = null,
                privacyUrl = null,
                termsUrl = null,
                spaceId = resolvedSpaceId,
                serviceAccountMemberType = MembershipEntity.MEMBER_TYPE_AGENT
            )
        )
        val applicationInternalId = secretResp.internalId
            ?: throwError(ErrorCodeEnum.BUSINESS_ERROR, "应用创建返回缺少内部ID")
        val membershipId = applicationAdminService.findServiceAccountMembershipId(applicationInternalId.toString())
            ?: throwError(ErrorCodeEnum.BUSINESS_ERROR, "SA membership 创建失败: $clientId")
        val createdBy = RequestContext.getUserId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前用户ID")

        // ⑥ 模板角色 → MACHINE 主体（subject_id = AGENT membership id）
        roleIds.forEach { roleId -> roleService.assignToMachine(membershipId, roleId, createdBy, null) }

        // ⑦ 原生入组织树（ADR-1：默认挂 ownerTeamId 对应部门，自动进入 DataScope 与 ABAC organizationIds）
        if (ownerTeamId != null) {
            agentIdentityRepository.upsertPrimaryOrgRelation(tenantId, resolvedSpaceId, ownerTeamId, membershipId)
        }

        // ⑧ 登记行（治理权威）
        val now = OffsetDateTime.now()
        val agentUuid = UuidUtils.generateV7()
        val entity = AgentIdentityEntity(
            id = agentIdentityRepository.nextId(),
            uuid = agentUuid,
            tenantId = tenantId,
            spaceId = resolvedSpaceId,
            applicationId = applicationInternalId,
            hostingMode = AgentIdentityEntity.HOSTING_STANDALONE_CLIENT,
            membershipId = membershipId,
            aic = req.aic?.let(AicCodec::normalize),
            aicStatus = if (req.aic != null) {
                AgentIdentityEntity.STATUS_REGISTERED
            } else {
                AgentIdentityEntity.STATUS_PENDING
            },
            source = AgentIdentityEntity.SOURCE_MANUAL,
            displayName = req.displayName,
            description = req.description,
            templateId = template.id,
            ownerTeamId = ownerTeamId,
            ownerUserId = ownerUserId,
            lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE,
            allowDelegation = template.allowDelegation,
            maxDelegationDepth = template.maxDelegationDepth,
            externalAgentSystem = normalizedExternalSystem ?: req.externalAgentSystem,
            externalAgentId = normalizedExternalId,
            agentCode = req.agentCode ?: "agent-${clientId.takeLast(8)}",
            autonomyLevel = resolvedAutonomy,
            boundaryOverride = boundaryOverrideJson,
            maxTokenTtlOverride = ttlOverride,
            createdBy = createdBy,
            updatedBy = createdBy,
            createdAt = now,
            updatedAt = now
        )
        agentIdentityRepository.insert(entity)

        // ⑨ 生命周期事件（上下文字段全部自带，AFTER_COMMIT 异步消费；Task 9 落监听器）
        eventPublisher.publishEvent(
            AgentLifecycleEvent(
                eventType = EVENT_AGENT_CREATED,
                agentId = agentUuid,
                agentCode = entity.agentCode,
                tenantId = tenantId,
                tenantCode = RequestContext.getTenantCode(),
                spaceId = resolvedSpaceId,
                ownerTeamUuid = req.ownerTeamUuid,
                ownerUserUuid = agentIdentityRepository.ownerUserUuidById(ownerUserId) ?: req.ownerUserUuid
            )
        )
        logger.info(
            "实例化 Agent: tenantId={}, spaceId={}, agentUuid={}, templateId={}, applicationId={}, ownerTeamId={}, ownerUserId={}, autonomy={}",
            tenantId, resolvedSpaceId, agentUuid, template.id, applicationInternalId, ownerTeamId, ownerUserId, resolvedAutonomy
        )

        return AgentInstantiateResp(
            agent = toResp(
                entity,
                template = template,
                templateRef = AgentTemplateRef(
                    uuid = template.uuid ?: "",
                    code = template.code,
                    name = template.name,
                    version = template.version
                ),
                applicationUuid = secretResp.id,
                ownerRef = OwnerRef(
                    team = ownerTeamId?.let(agentIdentityRepository::ownerTeamRefById),
                    user = agentIdentityRepository.ownerUserRefById(ownerUserId)
                ),
                tenantUuid = entity.tenantId?.let(::tenantUuidById)
            ),
            clientId = clientId,
            clientSecret = secretResp.clientSecret
        )
    }

    // ========== 查询与更新（Task 11 /admv1/agents 读侧） ==========

    override fun getByUuid(uuid: String): AgentResp? =
        agentIdentityRepository.findByUuid(uuid)?.let(::toRespWithRefs)

    override fun pageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AgentResp> {
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")
        val extra = listOfNotNull(
            AgentRsqlFilterAdapter.parse(filter),
            AgentRsqlFilterAdapter.keyword(q)
        ).reduceOrNull(Condition::and)
        val page = agentIdentityRepository.pageByFilter(
            tenantId = tenantId,
            extraCondition = extra,
            orderBy = AgentRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        )
        // 应用 uuid 走既有批量反查；模板/owner Ref 逐行反解（P8 再批量化，N+1 可接受）
        val applicationUuids = agentIdentityRepository.applicationUuidsByIds(
            page.data.mapNotNull { it.applicationId }.distinct()
        )
        val resps = page.data.map { entity ->
            val template = entity.templateId?.let(agentTemplateRepository::findById)
            toResp(
                entity,
                template = template,
                templateRef = template?.let {
                    AgentTemplateRef(
                        uuid = it.uuid ?: "",
                        code = it.code,
                        name = it.name,
                        version = it.version
                    )
                } ?: entity.templateId?.let(agentTemplateRepository::refById),
                applicationUuid = entity.applicationId?.let(applicationUuids::get),
                ownerRef = ownerRefOf(entity),
                tenantUuid = entity.tenantId?.let(::tenantUuidById)
            )
        }
        return PageResult.of(resps, page.pagination.total, page.pagination.page, page.pagination.size)
    }

    override fun update(uuid: String, request: AgentUpdateReq): AgentResp {
        val entity = requireAgent(uuid)

        // agentCode 租户内唯一（DB 约束 uk_agent_identities_agent_code 兜底）；
        // 与原值相同视为未变更，跳过预检
        request.agentCode?.let { newCode ->
            val trimmed = newCode.trim()
            if (trimmed != entity.agentCode) {
                val tenantId = entity.tenantId
                    ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")
                agentIdentityRepository.findByAgentCode(tenantId, trimmed)?.let {
                    throwError(ErrorCodeEnum.AGENT_CODE_DUPLICATED, "agent 编码已存在: $trimmed")
                }
                entity.agentCode = trimmed
            }
        }
        request.displayName?.let { entity.displayName = it }
        request.description?.let { entity.description = it }
        touch(entity)
        agentIdentityRepository.update(entity)
        logger.info("更新 Agent 治理元数据: agentUuid={}", uuid)
        return toRespWithRefs(entity)
    }

    // ========== 生命周期状态机（Task 8 撤销矩阵） ==========

    override fun suspend(uuid: String): AgentResp {
        val entity = requireAgent(uuid)
        throwError(
            should = entity.lifecycleStatus !in SUSPENDABLE_STATES,
            errorCode = ErrorCodeEnum.AGENT_LIFECYCLE_INVALID,
            "当前生命周期状态不允许停用: ${entity.lifecycleStatus}"
        )
        // 撤销联动：吊销底层应用全部 token + 停用应用（一体）
        suspendUnderlyingApplication(entity)
        return applyLifecycleTransition(entity, AgentIdentityEntity.LIFECYCLE_SUSPENDED, EVENT_AGENT_SUSPENDED)
    }

    override fun activate(uuid: String): AgentResp {
        val entity = requireAgent(uuid)
        throwError(
            should = entity.lifecycleStatus != AgentIdentityEntity.LIFECYCLE_SUSPENDED,
            errorCode = ErrorCodeEnum.AGENT_LIFECYCLE_INVALID,
            "仅停用状态可激活（ORPHANED 须先转移归属）: ${entity.lifecycleStatus}"
        )
        activateUnderlyingApplication(entity)
        return applyLifecycleTransition(entity, AgentIdentityEntity.LIFECYCLE_ACTIVE, EVENT_AGENT_ACTIVATED)
    }

    override fun retire(uuid: String): AgentResp {
        val entity = requireAgent(uuid)
        throwError(
            should = entity.lifecycleStatus == AgentIdentityEntity.LIFECYCLE_RETIRED,
            errorCode = ErrorCodeEnum.AGENT_LIFECYCLE_INVALID,
            "Agent 已退役，不可重复退役: ${entity.uuid}"
        )
        // 撤销联动：应用永久停用+断流 → 停 SA membership（缓存逐出+存量 token 吊销）
        suspendUnderlyingApplication(entity)
        disableServiceAccountMembership(entity)
        return applyLifecycleTransition(entity, AgentIdentityEntity.LIFECYCLE_RETIRED, EVENT_AGENT_RETIRED)
    }

    override fun transferOwner(uuid: String, newTeamUuid: String, newUserUuid: String): AgentResp {
        val entity = requireAgent(uuid)
        val newTeamId = agentIdentityRepository.ownerTeamIdByUuid(newTeamUuid)
            ?: throwError(ErrorCodeEnum.AGENT_OWNER_REQUIRED, "owner 团队不存在: $newTeamUuid")
        val newUserId = agentIdentityRepository.ownerUserIdByUuid(newUserUuid)
            ?: throwError(ErrorCodeEnum.AGENT_OWNER_REQUIRED, "owner 用户不存在: $newUserUuid")
        // ORPHANED 唯一出口：归属落定即复活，先恢复底层应用换 token 能力
        // （激活失败即中止，不落 ACTIVE——否则成 suspend/retire 都走不通的死局）
        if (entity.lifecycleStatus == AgentIdentityEntity.LIFECYCLE_ORPHANED) {
            activateUnderlyingApplication(entity)
            entity.lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE
        }
        entity.ownerTeamId = newTeamId
        entity.ownerUserId = newUserId
        touch(entity)
        agentIdentityRepository.update(entity)
        // 同步更新组织树归属（ADR-1）
        val tenantId = entity.tenantId ?: RequestContext.getTenantId() ?: 0L
        val membershipId = entity.applicationId?.let {
            applicationAdminService.findServiceAccountMembershipId(it.toString())
        }
        if (membershipId != null && tenantId > 0L) {
            agentIdentityRepository.upsertPrimaryOrgRelation(
                tenantId = tenantId,
                spaceId = entity.spaceId ?: 0L,
                orgId = newTeamId,
                membershipId = membershipId
            )
        }
        evictGuardCache(entity)
        eventPublisher.publishEvent(
            lifecycleEvent(EVENT_AGENT_OWNER_TRANSFERRED, entity, newTeamUuid, newUserUuid)
        )
        logger.info("Agent owner 转移: agentUuid={}, ownerTeamId={}, ownerUserId={}", uuid, newTeamId, newUserId)
        return toRespWithRefs(entity)
    }

    override fun rotateCredentials(uuid: String, gracePeriodHours: Long?): AgentCredentialResp {
        val entity = requireAgent(uuid)
        val appId = requireApplicationId(entity)
        val rotated = applicationSecretService?.let { svc ->
            val effectiveGrace = gracePeriodHours ?: DEFAULT_GRACE_PERIOD_HOURS
            val resp = svc.rotateSecret(
                appId.toString(),
                ApplicationSecretRotateReq(gracePeriodHours = effectiveGrace)
            )
            val clientId = agentIdentityRepository.applicationClientIdById(appId)
            AgentCredentialResp(
                clientId = clientId,
                clientSecret = resp.clientSecret,
                secretExposedAt = resp.secretExposedAt,
                gracePeriodHours = effectiveGrace,
                previousSecretExpiresAt = resp.oldSecretExpiresAt
            )
        } ?: run {
            val secret = applicationAdminService.resetSecret(appId.toString())
                ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "底层应用不存在")
            AgentCredentialResp(
                clientId = secret.clientId,
                clientSecret = secret.clientSecret,
                secretExposedAt = secret.secretExposedAt
            )
        }
        eventPublisher.publishEvent(lifecycleEvent(EVENT_AGENT_CREDENTIALS_ROTATED, entity))
        logger.info("Agent 凭据轮换: agentUuid={}", uuid) // 一次性 secret/clientSecret 绝不落日志
        return rotated
    }

    override fun updateAutonomy(uuid: String, autonomyLevel: String, reason: String?): AgentResp {
        val level = AgentAutonomyLevel.fromCodeOrNull(autonomyLevel)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法自主度分级: $autonomyLevel")
        val entity = requireAgent(uuid)
        val fromLevel = entity.autonomyLevel
        entity.autonomyLevel = level.code
        touch(entity)
        agentIdentityRepository.update(entity)
        evictGuardCache(entity)
        eventPublisher.publishEvent(lifecycleEvent(EVENT_AGENT_AUTONOMY_CHANGED, entity))
        logger.info("Agent 自主度变更: agentUuid={}, {} -> {}, reason={}", uuid, fromLevel, level.code, reason)
        return toRespWithRefs(entity)
    }

    override fun markReviewed(uuid: String): AgentResp {
        val entity = requireAgent(uuid)
        entity.lastReviewedAt = OffsetDateTime.now()
        touch(entity)
        agentIdentityRepository.update(entity)
        logger.info("Agent 完成周期复审: agentUuid={}", uuid)
        return toRespWithRefs(entity)
    }

    override fun syncFromAic(uuid: String, newAicStatus: String) {
        val target = when (newAicStatus) {
            AgentIdentityEntity.STATUS_REVOKED -> AgentIdentityEntity.LIFECYCLE_RETIRED
            AgentIdentityEntity.STATUS_SUSPENDED, AgentIdentityEntity.STATUS_REJECTED ->
                AgentIdentityEntity.LIFECYCLE_SUSPENDED
            else -> return // REGISTERED / PENDING：无 lifecycle 变更
        }
        val entity = requireAgent(uuid)
        // 终态不降级；已与目标一致时幂等跳过（避免重复断流与重复事件）
        if (entity.lifecycleStatus == AgentIdentityEntity.LIFECYCLE_RETIRED ||
            entity.lifecycleStatus == target
        ) {
            return
        }
        when (target) {
            AgentIdentityEntity.LIFECYCLE_RETIRED -> retire(uuid)
            else -> suspend(uuid)
        }
    }

    override fun onAicTransition(uuid: String, toStatus: String) = syncFromAic(uuid, toStatus)

    // ========== 私有工具 ==========

    /**
     * Resp 组装：关联对象一律 uuid 化 Ref 小对象（[AicRef]/[AgentTemplateRef]/
     * [OwnerRef]/[ExternalAgentRef]），内部雪花 id 走 @JsonIgnore 双轨字段。
     *
     * - 实例化路径：模板 Ref 取已加载实体（uuid/code/name/version），owner Ref
     *   由归属内部 id 反查（uuid + name），应用取 secretResp.id；
     * - 读取/生命周期路径（[toRespWithRefs]）：全部由内部 id 反解
     *   （[AgentIdentityRepository.applicationUuidById]/ownerTeamRefById/
     *   ownerUserRefById、[AgentTemplateRepository.refById]、租户经
     *   [TenantRepository.findTenantById]；逐行回源 N+1 由 P8 优化）。
     */
    private fun toResp(
        entity: AgentIdentityEntity,
        template: AgentTemplateEntity? = null,
        templateRef: AgentTemplateRef?,
        applicationUuid: String?,
        ownerRef: OwnerRef?,
        tenantUuid: String?
    ): AgentResp {
        val mergedBoundary = AgentBoundary.mergeTighter(
            AgentBoundary.fromJson(template?.boundary),
            AgentBoundary.fromJson(entity.boundaryOverride)
        ).toMap().takeIf { it.isNotEmpty() }
        val effectiveTtl = listOfNotNull(
            template?.maxTokenTtlSeconds,
            entity.maxTokenTtlOverride
        ).filter { it > 0 }.minOrNull()
        val spaceIdLong = entity.spaceId ?: 0L
        return AgentResp(
            id = entity.uuid,
            internalId = entity.id,
            agentCode = entity.agentCode,
            displayName = entity.displayName,
            description = entity.description,
            lifecycleStatus = entity.lifecycleStatus,
            aic = if (entity.aic == null && entity.aicStatus == null) {
                null
            } else {
                AicRef(aic = entity.aic, status = entity.aicStatus)
            },
            template = templateRef,
            internalTemplateId = entity.templateId,
            applicationId = applicationUuid,
            internalApplicationId = entity.applicationId,
            owner = ownerRef,
            internalOwnerTeamId = entity.ownerTeamId,
            internalOwnerUserId = entity.ownerUserId,
            allowDelegation = entity.allowDelegation,
            maxDelegationDepth = entity.maxDelegationDepth,
            externalAgent = if (entity.externalAgentSystem == null && entity.externalAgentId == null) {
                null
            } else {
                ExternalAgentRef(system = entity.externalAgentSystem, id = entity.externalAgentId)
            },
            source = entity.source,
            lastReviewedAt = entity.lastReviewedAt,
            createdAt = entity.createdAt,
            tenantId = tenantUuid,
            internalTenantId = entity.tenantId,
            spaceId = if (spaceIdLong > 0L) agentIdentityRepository.spaceUuidById(spaceIdLong) else null,
            internalSpaceId = spaceIdLong,
            autonomyLevel = entity.autonomyLevel ?: AgentAutonomyLevel.DEFAULT.code,
            effectiveBoundary = mergedBoundary,
            effectiveMaxTokenTtlSeconds = effectiveTtl
        )
    }

    /** 读取/生命周期路径的 Resp 组装：关联 Ref 由内部 id 反解。 */
    private fun toRespWithRefs(entity: AgentIdentityEntity): AgentResp {
        val template = entity.templateId?.let(agentTemplateRepository::findById)
        return toResp(
            entity,
            template = template,
            templateRef = template?.let {
                AgentTemplateRef(
                    uuid = it.uuid ?: "",
                    code = it.code,
                    name = it.name,
                    version = it.version
                )
            } ?: entity.templateId?.let(agentTemplateRepository::refById),
            applicationUuid = entity.applicationId?.let(agentIdentityRepository::applicationUuidById),
            ownerRef = ownerRefOf(entity),
            tenantUuid = entity.tenantId?.let(::tenantUuidById)
        )
    }

    /** 登记行归属内部 id → [OwnerRef]（无归属时整体为 null，不产出空壳对象）。 */
    private fun ownerRefOf(entity: AgentIdentityEntity): OwnerRef? =
        if (entity.ownerTeamId == null && entity.ownerUserId == null) {
            null
        } else {
            OwnerRef(
                team = entity.ownerTeamId?.let(agentIdentityRepository::ownerTeamRefById),
                user = entity.ownerUserId?.let(agentIdentityRepository::ownerUserRefById)
            )
        }

    /** 租户内部 id → uuid（Resp 的 tenant_id 字段）。 */
    private fun tenantUuidById(id: Long): String? = tenantRepository.findTenantById(id)?.uuid

    /** clientId 缺省后缀：UUIDv7 十六进制前 8 位（小写，满足应用编码 ^[a-z0-9-]+$）。 */
    private fun nextAgentCodeSuffix(): String =
        UuidUtils.generateV7().replace("-", "").take(SUFFIX_LENGTH).lowercase()

    private fun parseLongList(json: String?): List<Long>? {
        val text = json?.takeIf { it.isNotBlank() } ?: return null
        return runCatching { JacksonUtils.parseList(text, Long::class.java) }
            .onFailure { logger.warn("Agent 模板 role_ids JSON 解析失败: {}", text, it) }
            .getOrNull()
    }

    private fun parseStringList(json: String?): List<String>? {
        val text = json?.takeIf { it.isNotBlank() } ?: return null
        return runCatching { JacksonUtils.parseList(text, String::class.java) }
            .onFailure { logger.warn("Agent 模板 scopes JSON 解析失败: {}", text, it) }
            .getOrNull()
    }

    /** uuid → 登记行（生命周期操作统一入口解析）。 */
    private fun requireAgent(uuid: String): AgentIdentityEntity =
        agentIdentityRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "Agent 不存在: $uuid")

    /** 底层应用内部 id（无实例化载体的登记行无应用可联动）。 */
    private fun requireApplicationId(entity: AgentIdentityEntity): Long =
        entity.applicationId
            ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "底层应用不存在")

    /** 停用底层应用（断流+停用一体）；应用缺失视为联动失败。 */
    private fun suspendUnderlyingApplication(entity: AgentIdentityEntity) {
        applicationAdminService.suspendApplication(requireApplicationId(entity).toString())
            ?: throwError(ErrorCodeEnum.BUSINESS_ERROR, "底层应用停用失败: 应用不存在")
    }

    /**
     * 激活底层应用（恢复换 token 能力）；应用缺失/已删除（0 行更新）视为联动失败
     * ——不落 ACTIVE，否则得到 suspend/retire 均走不通的 phantom-ACTIVE 死局。
     */
    private fun activateUnderlyingApplication(entity: AgentIdentityEntity) {
        applicationAdminService.activateApplication(requireApplicationId(entity).toString())
            ?: throwError(ErrorCodeEnum.BUSINESS_ERROR, "底层应用不存在或已删除，无法激活")
    }

    /**
     * 停用 SA membership（status → 0：状态缓存逐出 + 非 ACTIVE 存量 token 吊销）。
     * membership 解析失败按告警跳过——应用侧断流已先行完成，不得阻断退役主流程。
     */
    private fun disableServiceAccountMembership(entity: AgentIdentityEntity) {
        val applicationId = entity.applicationId ?: return
        val membershipId = applicationAdminService.findServiceAccountMembershipId(applicationId.toString())
        if (membershipId == null) {
            logger.warn(
                "SA membership 解析失败，跳过 membership 停用: agentUuid={}, applicationId={}",
                entity.uuid, applicationId
            )
            return
        }
        // 保留 AGENT/SERVICE_ACCOUNT 原类型，不误降级为 SERVICE_ACCOUNT
        val memberType = if (agentIdentityRepository.findByApplicationId(applicationId) != null) {
            MembershipEntity.MEMBER_TYPE_AGENT
        } else {
            MembershipEntity.MEMBER_TYPE_SERVICE_ACCOUNT
        }
        membershipBaseService?.update(
            membershipId,
            memberType,
            MembershipEntity.STATUS_DISABLED
        )
    }

    /** 落 lifecycle 状态 + 审计列，再发生命周期事件（AFTER_COMMIT 异步消费）；返回流转后的 Resp。 */
    private fun applyLifecycleTransition(
        entity: AgentIdentityEntity,
        targetStatus: String,
        eventType: String
    ): AgentResp {
        val fromStatus = entity.lifecycleStatus
        entity.lifecycleStatus = targetStatus
        touch(entity)
        agentIdentityRepository.update(entity)
        evictGuardCache(entity)
        eventPublisher.publishEvent(lifecycleEvent(eventType, entity))
        logger.info("Agent lifecycle 流转: agentUuid={}, {} -> {}", entity.uuid, fromStatus, targetStatus)
        return toRespWithRefs(entity)
    }

    /** 必须显式归属有效 Space（入参 space_id > RequestContext.getSpaceId()，缺失或非法抛 VALIDATION_ERROR）。 */
    private fun resolveMandatorySpaceId(tenantId: Long, rawSpaceId: String?): Long {
        val candidate = rawSpaceId?.takeIf { it.isNotBlank() }
        if (candidate != null) {
            return agentIdentityRepository.resolveSpaceId(tenantId, candidate)
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "Space 不存在或不属于当前租户: $candidate")
        }
        val ctxSpaceId = RequestContext.getSpaceId()?.takeIf { it > 0L }
        if (ctxSpaceId != null) {
            return ctxSpaceId
        }
        throwError(ErrorCodeEnum.VALIDATION_ERROR, "数字员工必须显式归属空间（space_id 不能为空）")
    }

    /** 主动失效准入守卫缓存（集群 Redis + Pub/Sub 广播）。 */
    private fun evictGuardCache(entity: AgentIdentityEntity) {
        val appId = entity.applicationId ?: return
        val clientId = agentIdentityRepository.findClientIdByApplicationId(appId) ?: return
        guardCacheInvalidator?.evict(clientId)
    }

    /** 审计列刷新（updatedBy/updatedAt）。 */
    private fun touch(entity: AgentIdentityEntity) {
        entity.updatedBy = RequestContext.getUserId()
        entity.updatedAt = OffsetDateTime.now()
    }

    /**
     * 生命周期事件组装：上下文全部自带（禁 ThreadLocal 依赖，监听器在不同线程消费）。
     * owner uuid 由内部 id 反解（仅用于事件/Resp，缺省为空）。
     */
    private fun lifecycleEvent(
        eventType: String,
        entity: AgentIdentityEntity,
        ownerTeamUuid: String? = entity.ownerTeamId?.let(agentIdentityRepository::ownerTeamUuidById),
        ownerUserUuid: String? = entity.ownerUserId?.let(agentIdentityRepository::ownerUserUuidById)
    ): AgentLifecycleEvent = AgentLifecycleEvent(
        eventType = eventType,
        agentId = entity.uuid ?: "",
        agentCode = entity.agentCode,
        tenantId = entity.tenantId ?: RequestContext.getTenantId() ?: 0L,
        tenantCode = RequestContext.getTenantCode(),
        spaceId = RequestContext.getSpaceId() ?: 0L,
        ownerTeamUuid = ownerTeamUuid,
        ownerUserUuid = ownerUserUuid
    )

    companion object {
        /** M2M 应用固定参数 */
        private const val APP_TYPE_SERVICE = "SERVICE"
        private const val GRANT_CLIENT_CREDENTIALS = "client_credentials"
        private const val GRANT_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
        private const val AUTH_METHOD_PRIVATE_KEY_JWT = "private_key_jwt"
        private const val AUTH_METHOD_CLIENT_SECRET_POST = "client_secret_post"

        /** 外部 Agent 系统缺省标识（冲突检查用） */
        private const val DEFAULT_EXTERNAL_SYSTEM = "external"

        /** clientId 缺省后缀长度（agentCode 派生取 clientId 尾 8 位，两者对齐） */
        private const val SUFFIX_LENGTH = 8

        /** 事件类型：agent.created */
        const val EVENT_AGENT_CREATED = "agent.created"

        /** 事件类型：agent.*（Task 8 生命周期发布，Task 9 webhook 监听器消费） */
        const val EVENT_AGENT_SUSPENDED = "agent.suspended"
        const val EVENT_AGENT_ACTIVATED = "agent.activated"
        const val EVENT_AGENT_RETIRED = "agent.retired"
        const val EVENT_AGENT_OWNER_TRANSFERRED = "agent.owner-transferred"
        const val EVENT_AGENT_CREDENTIALS_ROTATED = "agent.credentials-rotated"
        const val EVENT_AGENT_AUTONOMY_CHANGED = "agent.autonomy-changed"
        private const val DEFAULT_GRACE_PERIOD_HOURS = 48L

        /** suspend 允许的来源状态（ACTIVE / ORPHANED） */
        private val SUSPENDABLE_STATES = setOf(
            AgentIdentityEntity.LIFECYCLE_ACTIVE,
            AgentIdentityEntity.LIFECYCLE_ORPHANED
        )

        /** 高风险模板 → private_key_jwt 客户端认证 */
        private val RISKY_LEVELS = setOf(AgentTemplateEntity.RISK_HIGH, AgentTemplateEntity.RISK_CRITICAL)
    }
}
