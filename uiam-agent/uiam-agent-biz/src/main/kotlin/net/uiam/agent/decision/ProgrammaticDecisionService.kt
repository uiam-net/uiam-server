package net.uiam.agent.decision

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.stereotype.Service
import net.uiam.agent.approval.service.AgentActionApprovalService
import net.uiam.agent.approval.service.MandateVerifyResult
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.enums.AgentAutonomyLevel
import net.uiam.agent.domain.model.AgentBoundary
import net.uiam.agent.immunity.AgentAnomalyDetector
import net.uiam.agent.outbound.repository.OutboundToolAuthzRecord
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.service.ToolAuthorization
import net.uiam.agent.service.ToolAuthorizationService
import net.uiam.agent.toolprovider.ToolProviderRepository
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditResultEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.AuditSubjectResolver
import net.uiam.audit.service.IAuditLogService
import net.uiam.authn.domain.model.AgentBrokerPolicy
import net.uiam.authn.domain.model.ToolPepPolicy
import net.uiam.authn.service.IPersonalApiKeyService
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.enums.RemediationTypeEnum
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.domain.resp.DataScopeResult
import net.uiam.authz.service.IPermissionService
import net.uiam.authz.service.IPolicyDecisionService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.util.UUID

/**
 * Programmatic PDP 决策引擎（POST /v1/authz/decisions，Batch 2B）。
 *
 * 面向无网关 Agent 编排器（如 外部编排平台）与 SDK：
 * - HTTP 200 始终返回结构化 5 态裁决（ALLOW / DENY / APPROVAL_REQUIRED / CONSENT_REQUIRED / BUDGET_EXCEEDED）；
 * - 支持委托态 JWT 与受信任 Broker M2M 代查（显式传 agent_uuid + subject_membership_uuid）；
 * - 支持动态未注册工具的分类/风险级通配策略（unknown_tool_mode: POLICY_FALLBACK / DENY_BY_DEFAULT）；
 * - 支持外部调用渠道（mcp_external / UNTRUSTED_DCR / EXTERNAL_MCP_CLIENT）自主度封顶与 non_interactive 熔断；
 * - 审批通过后经 `agent.approval.decided` + `mandate_exchange_code` 闭环唤醒编排器。
 */
@Service
open class ProgrammaticDecisionService(
    private val agentIdentityRepository: AgentIdentityRepository,
    private val agentTemplateRepository: AgentTemplateRepository,
    private val toolAuthorizationService: ToolAuthorizationService,
    private val toolAuthzRepository: OutboundToolAuthzRepository,
    private val toolProviderRepository: ToolProviderRepository? = null,
    private val policyDecisionServiceProvider: ObjectProvider<IPolicyDecisionService>? = null,
    private val approvalServiceProvider: ObjectProvider<AgentActionApprovalService>? = null,
    private val membershipRepositoryProvider: ObjectProvider<MembershipRepository>? = null,
    private val auditLogServiceProvider: ObjectProvider<IAuditLogService>? = null,
    private val auditSubjectResolverProvider: ObjectProvider<AuditSubjectResolver>? = null,
    private val anomalyDetectorProvider: ObjectProvider<AgentAnomalyDetector>? = null,
    private val deptLeaderResolverProvider: ObjectProvider<DeptLeaderResolver>? = null,
    private val tokenBlacklistServiceProvider: ObjectProvider<ITokenBlacklistService>? = null,
    private val personalApiKeyServiceProvider: ObjectProvider<IPersonalApiKeyService>? = null,
    private val permissionServiceProvider: ObjectProvider<IPermissionService>? = null
) {
    private val logger = LoggerFactory.getLogger(ProgrammaticDecisionService::class.java)

    companion object {
        private val CLASSIFICATION_RANK = mapOf(
            "PUBLIC" to 0, "S1" to 0,
            "INTERNAL" to 1, "S2" to 1,
            "CONFIDENTIAL" to 2, "S3" to 2,
            "RESTRICTED" to 3, "SECRET" to 3, "S4" to 3
        )
        private val WRITE_OR_HIGHER_RISKS = setOf("write", "destructive", "external_egress")
        private val EXTERNAL_LOW_TRUST_LEVELS = setOf("EXTERNAL_MCP_CLIENT", "UNTRUSTED_DCR")

        /** `data_scope.type` 中以 `org_uuids` 集合表达范围的档位（§4.5 映射表）。 */
        private val SET_BEARING_DATA_SCOPES = setOf("dept_and_sub", "dept_only", "custom")

        /** obligations 保留键（下方按归并规则处理，其余 PDP 未知键原样透传）。 */
        private val MERGED_OBLIGATION_KEYS = setOf("data_scope", "mask_fields", "max_rows")

        /** 与 `OutboundProviderAdminService.VALID_EFFECTS` 同值的逐工具 HITL 规则效应。 */
        internal const val EFFECT_REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    }

    open fun decide(req: ProgrammaticDecisionReq): ProgrammaticDecisionResp {
        val evaluation = evaluate(req, target = null, denyUnregistered = false)
        return persist(evaluation.resp.decisionId, req, evaluation.agentUuid, evaluation.subjectUuid, evaluation.resp)
    }

    /**
     * 出站授权（[net.uiam.agent.outbound.service.OutboundAuthorizationService]）专用入口。
     *
     * 与 [decide] 共用同一套分层评估，差异只有三点：
     * - 不写审计、不记风险计数（出站侧自有收尾，避免重复）；
     * - 未注册工具一律 DENY（出站要取第三方凭据，不走 POLICY_FALLBACK）；
     * - 调用方已解析好的目标成员经 [target] 传入，供 JWT 不带 `user_id` 时兜底。
     */
    internal fun decideForOutbound(req: ProgrammaticDecisionReq, target: OutboundPdpTarget?): OutboundPdpOutcome {
        val evaluation = evaluate(req, target = target, denyUnregistered = true)
        return OutboundPdpOutcome(
            resp = evaluation.resp,
            agent = evaluation.agent,
            allowRuleProviderCode = evaluation.allowRuleProviderCode
        )
    }

    private fun evaluate(req: ProgrammaticDecisionReq, target: OutboundPdpTarget?, denyUnregistered: Boolean): PdpEvaluation {
        val decisionId = UUID.randomUUID().toString()
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")
        val auth = SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken
        val jwt = auth?.token
        val evaluatedLayers = mutableListOf<String>()

        val toolName = req.tool.name.trim()
        val toolCategory = req.tool.category?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        val riskLevel = req.tool.riskLevel?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: "read"
        val entryChannel = req.context?.entryChannel?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: "web"
        val callerClientId = req.context?.callerClientId?.trim()?.takeIf { it.isNotEmpty() }
            ?: jwt?.claims?.get("caller_client_id")?.toString()?.takeIf { it.isNotBlank() }
        val clientTrustLevel = req.context?.clientTrustLevel?.trim()?.uppercase()?.takeIf { it.isNotEmpty() }
            ?: jwt?.claims?.get("client_trust_level")?.toString()?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        val interactionMode = req.context?.interactionMode?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: "interactive"

        // 0. 主体快照：agent uuid 解析（body 优先，回落 JWT agent_id claim；
        // 命名其他 agent 的 body-over-JWT 既有 Broker 行为保持不变）。
        val agentUuid = req.agentUuid?.trim()?.takeIf { it.isNotEmpty() }
            ?: jwt?.claims?.get("agent_id")?.toString()?.takeIf { it.isNotBlank() }
        val agentInvolved = agentUuid != null
        val agent = agentUuid?.let { agentIdentityRepository.findByUuid(it) }
        var allowRule: OutboundToolAuthzRecord? = null
        var approvalRule: OutboundToolAuthzRecord? = null
        // 评估收尾：只打包结果，不落审计（审计见 persist）
        fun finish(
            decisionId: String,
            req: ProgrammaticDecisionReq,
            agentUuid: String?,
            subjectUuid: String?,
            resp: ProgrammaticDecisionResp
        ): PdpEvaluation = PdpEvaluation(
            resp = resp,
            agentUuid = agentUuid,
            subjectUuid = subjectUuid,
            agent = agent,
            allowRuleProviderCode = allowRule?.outboundProviderCode ?: approvalRule?.outboundProviderCode
        )

        // 受信任 Broker 应用（M2M 代查）与 tool_pep_policy 调用方（Task 8 PDP 代查）
        // ——提前解析，人类路径主体守卫 / unknown_tool_mode / 提供方探测守卫共用。
        // 应用记录只查一次，两份策略同源解析（Task 9 复审 carried-pointer 3）。
        val callerApplication = resolveCallerClientApplication(jwt)
        val brokerPolicy = brokerPolicyOf(callerApplication)
        val toolPepPolicy = toolPepPolicyOf(callerApplication)

        // 0b. 人类路径主体守卫（Task 9）：无 agent 时，显式 subject_membership_uuid
        // 仅在「调用方本人主体」「注册 Broker 代查」或「tool_pep_policy 代查
        // （allow_pdp_delegated_check=true，Task 8）」下可用，否则 fail-closed DENY。
        // 守卫先于任何评估被点名主体权限的层级（RBAC / ABAC）。
        if (!agentInvolved) {
            val explicitSubjectUuid = resolveSubjectMembershipUuid(req, jwt)
            if (explicitSubjectUuid != null &&
                !isSubjectAllowedForCaller(explicitSubjectUuid, jwt, tenantId, brokerPolicy, toolPepPolicy)
            ) {
                return finish(
                    decisionId, req, agentUuid, req.subjectMembershipUuid,
                    ProgrammaticDecisionResp(
                        decisionId = decisionId,
                        allowed = false,
                        decision = "DENY",
                        reasonCode = "SUBJECT_NOT_ALLOWED",
                        reasonMessage = "调用方无权以指定主体执行决策: $explicitSubjectUuid",
                        evaluatedLayers = evaluatedLayers
                    )
                )
            }
        }

        // 0c. tool_pep_policy 越权探测守卫（Task 8，Review Focus 3）：只要调用方带
        // tool_pep_policy，无论走哪条放行分支（显式主体 / agent_uuid 代查 / Broker），
        // 已归属提供方的请求工具必须由「启用中的提供方行」（status=1 且未软删，Ruling A）
        // 归属，且该提供方 code 落在 allowed_provider_codes 白名单（空集 = 不限制），
        // 否则 fail-closed DENY PROVIDER_NOT_ALLOWED。工具未归属任何提供方（未注册）
        // → 不做此检查，走既有 RBAC / POLICY_FALLBACK 语义。
        // 提供方目录（repository）缺失时同样 fail-closed——绝不静默跳过探测守卫
        // （Task 9 复审 carried-pointer 2）。wire reason 不携带归属提供方 code，
        // 避免向探测方泄露他系统策略（carried-pointer 1）；工具名保留以便 PEP 定位请求。
        if (toolPepPolicy != null) {
            if (toolProviderRepository == null) {
                return finish(
                    decisionId, req, agentUuid, req.subjectMembershipUuid,
                    ProgrammaticDecisionResp(
                        decisionId = decisionId,
                        allowed = false,
                        decision = "DENY",
                        reasonCode = "PROVIDER_NOT_ALLOWED",
                        reasonMessage = "工具提供方目录不可用，tool_pep_policy 探测守卫 fail-closed: $toolName",
                        evaluatedLayers = evaluatedLayers
                    )
                )
            }
            val ownedProviderCode = toolProviderRepository.findProviderCodeByToolName(tenantId, toolName)
            if (ownedProviderCode != null) {
                val enabledProviderCode = toolProviderRepository.findEnabledProviderCodeByToolName(tenantId, toolName)
                val providerAllowed = enabledProviderCode != null &&
                    (toolPepPolicy.allowedProviderCodes.isEmpty() ||
                        enabledProviderCode in toolPepPolicy.allowedProviderCodes)
                if (!providerAllowed) {
                    return finish(
                        decisionId, req, agentUuid, req.subjectMembershipUuid,
                        ProgrammaticDecisionResp(
                            decisionId = decisionId,
                            allowed = false,
                            decision = "DENY",
                            reasonCode = "PROVIDER_NOT_ALLOWED",
                            reasonMessage = "tool_pep_policy 白名单外的工具提供方探测被拒绝: $toolName",
                            evaluatedLayers = evaluatedLayers
                        )
                    )
                }
            }
        }

        // 1. Layer: AGENT_LIFECYCLE（数字员工路径专属：解析、生命周期、AIC 与 Space 隔离；
        // 人类路径整体跳过）
        if (agentInvolved) {
            evaluatedLayers += "AGENT_LIFECYCLE"
            if (agent == null) {
                return finish(
                    decisionId, req, agentUuid, null,
                    ProgrammaticDecisionResp(
                        decisionId = decisionId,
                        allowed = false,
                        decision = "DENY",
                        reasonCode = "AGENT_NOT_FOUND",
                        reasonMessage = "数字员工不存在: $agentUuid",
                        evaluatedLayers = evaluatedLayers
                    )
                )
            }
            if (agent.tenantId != null && agent.tenantId != tenantId) {
                return finish(
                    decisionId, req, agentUuid, null,
                    ProgrammaticDecisionResp(
                        decisionId = decisionId,
                        allowed = false,
                        decision = "DENY",
                        reasonCode = "AGENT_TENANT_MISMATCH",
                        reasonMessage = "数字员工不属于当前租户",
                        evaluatedLayers = evaluatedLayers
                    )
                )
            }
            val lifecycle = agent.lifecycleStatus?.takeIf { it.isNotBlank() } ?: AgentIdentityEntity.LIFECYCLE_ACTIVE
            if (lifecycle != AgentIdentityEntity.LIFECYCLE_ACTIVE) {
                return finish(
                    decisionId, req, agentUuid, null,
                    ProgrammaticDecisionResp(
                        decisionId = decisionId,
                        allowed = false,
                        decision = "DENY",
                        reasonCode = "AGENT_$lifecycle",
                        reasonMessage = "数字员工当前处于非活跃状态: $lifecycle",
                        effectiveAutonomyLevel = agent.autonomyLevel,
                        evaluatedLayers = evaluatedLayers
                    )
                )
            }
            val ctxSpace = RequestContext.getSpaceId()?.takeIf { it > 0L }
            val agentSpace = agent.spaceId?.takeIf { it > 0L }
            if (ctxSpace != null && agentSpace != null && ctxSpace != agentSpace) {
                return finish(
                    decisionId, req, agentUuid, null,
                    ProgrammaticDecisionResp(
                        decisionId = decisionId,
                        allowed = false,
                        decision = "DENY",
                        reasonCode = "AGENT_SPACE_MISMATCH",
                        reasonMessage = "数字员工跨 Space 越权访问被拒绝",
                        effectiveAutonomyLevel = agent.autonomyLevel,
                        evaluatedLayers = evaluatedLayers
                    )
                )
            }
        }

        // 2. Layer: TEMPLATE_BOUNDARY（数字员工路径专属：模板+实例只严不宽天花板 +
        // 自主度分级 + 外部渠道封顶；人类路径无自主度概念，effectiveAutonomyLevel=null）
        val template = if (agentInvolved) agent?.templateId?.let(agentTemplateRepository::findById) else null
        val mergedBoundary = AgentBoundary.mergeTighter(
            AgentBoundary.fromJson(template?.boundary),
            AgentBoundary.fromJson(agent?.boundaryOverride)
        )
        val rawAutonomy = AgentAutonomyLevel.normalizeOrDefault(agent?.autonomyLevel ?: template?.defaultAutonomyLevel)
        val isExternalLowTrust = entryChannel == "mcp_external" || clientTrustLevel in EXTERNAL_LOW_TRUST_LEVELS
        val effectiveAutonomy = if (isExternalLowTrust && rawAutonomy.rank > AgentAutonomyLevel.L1_SUPERVISED.rank) {
            AgentAutonomyLevel.L1_SUPERVISED
        } else {
            rawAutonomy
        }
        val autonomyWire = if (agentInvolved) effectiveAutonomy.code else null

        // 2a/2b/2c 共用的请求派生量（人类路径也计算，但检查只在 agent 路径执行）
        val actionCandidates = listOfNotNull(
            toolName,
            req.action?.trim()?.takeIf { it.isNotEmpty() },
            toolCategory?.let { "category:$it" },
            "risk:$riskLevel"
        )
        val reqClass = req.resource?.classification?.trim()?.uppercase()?.takeIf { it.isNotEmpty() }
        val maxClass = mergedBoundary.maxDataClassification?.trim()?.uppercase()?.takeIf { it.isNotEmpty() }

        if (agentInvolved) {
            evaluatedLayers += "TEMPLATE_BOUNDARY"

            // 2a. denied_actions 检查（精确工具名 / action / category:<cat> / risk:<risk>）
            if (actionCandidates.any { mergedBoundary.isActionDenied(it) }) {
                return finish(
                    decisionId, req, agentUuid, req.subjectMembershipUuid,
                    ProgrammaticDecisionResp(
                        decisionId = decisionId,
                        allowed = false,
                        decision = "DENY",
                        reasonCode = "BOUNDARY_ACTION_DENIED",
                        reasonMessage = "动作命中数字员工模板/实例禁止清单: $toolName",
                        effectiveAutonomyLevel = autonomyWire,
                        evaluatedLayers = evaluatedLayers
                    )
                )
            }

            // 2b. max_data_classification 检查（fail-closed）：未知请求密级按最严算；
            // 未知/损坏的 cap（不在 CLASSIFICATION_RANK 内）不得当「未设上限」放行——
            // 按最低可能秩处理，任何带密级请求一律 DENY（合法 cap 语义不变；空白/缺席
            // cap 仍是「无上限」，整体跳过本检查）。
            if (reqClass != null && maxClass != null) {
                val reqRank = CLASSIFICATION_RANK[reqClass] ?: Int.MAX_VALUE
                val maxRank = CLASSIFICATION_RANK[maxClass] ?: Int.MIN_VALUE
                if (reqRank > maxRank) {
                    return finish(
                        decisionId, req, agentUuid, req.subjectMembershipUuid,
                        ProgrammaticDecisionResp(
                            decisionId = decisionId,
                            allowed = false,
                            decision = "DENY",
                            reasonCode = "DATA_CLASSIFICATION_EXCEEDED",
                            reasonMessage = "资源密级 $reqClass 超过数字员工允许上限 $maxClass",
                            effectiveAutonomyLevel = autonomyWire,
                            evaluatedLayers = evaluatedLayers
                        )
                    )
                }
            }

            // 2c. L0_READONLY 严禁任何写/破坏性/外发动作
            if (effectiveAutonomy.isReadOnlyOnly() && riskLevel in WRITE_OR_HIGHER_RISKS) {
                return finish(
                    decisionId, req, agentUuid, req.subjectMembershipUuid,
                    ProgrammaticDecisionResp(
                        decisionId = decisionId,
                        allowed = false,
                        decision = "DENY",
                        reasonCode = "AUTONOMY_L0_READONLY_VIOLATION",
                        reasonMessage = "数字员工自主度为 L0_READONLY，禁止执行 $riskLevel 风险动作",
                        effectiveAutonomyLevel = autonomyWire,
                        evaluatedLayers = evaluatedLayers
                    )
                )
            }
        }

        // 3. Layer: RBAC（支持已注册 agent_tools 与未注册动态工具 POLICY_FALLBACK / DENY_BY_DEFAULT）
        evaluatedLayers += "RBAC"
        val targetSubject = resolveTargetSubject(tenantId, req, jwt, agent, target)

        // 3a. 实时吊销三道硬门禁（UTIS v1 Task 9）：插在目标主体解析之后、任何 RBAC
        // 规则查询之前——禁用/吊销的调用方永不触发规则评估。Task 8 的 0c 提供方探测
        // 守卫保持原位（更早，先于层级评估）。

        // 门禁 1：目标主体成员状态。uuid 在册但 status != 1 → DENY SUBJECT_DISABLED
        // （禁用 ≠ 不存在：彻底查无不在此拒——显式 uuid 路径由 resolveTargetSubject 的
        // 既有 MEMBERSHIP_NOT_FOUND 兜底；预置 target 路径 uuid 查无时同样跳过）。
        // 只核验可核验 membership uuid（显式 subject / 预置 target / membership_uuid
        // claim）；JWT sub 回落与 agent uuid 不是 membership uuid，不进此门禁。
        val targetSubjectUuid = targetSubject.membershipUuid
        if (targetSubject.membershipId != null && targetSubjectUuid != null && targetSubject.membershipUuidVerified) {
            val memberStatus = toolAuthzRepository.findMembershipStatusByUuid(tenantId, targetSubjectUuid)
            if (memberStatus != null && memberStatus != 1) {
                return finish(
                    decisionId, req, agentUuid, targetSubjectUuid,
                    ProgrammaticDecisionResp(
                        decisionId = decisionId,
                        allowed = false,
                        decision = "DENY",
                        reasonCode = "SUBJECT_DISABLED",
                        reasonMessage = "目标主体员工已被禁用: ${targetSubject.membershipUuid}",
                        evaluatedLayers = evaluatedLayers
                    )
                )
            }
        }

        // 门禁 2：调用方令牌 jti 实时吊销。无黑名单服务可用（ObjectProvider 为空，
        // 如无 Redis 环境）视为「无法核验」→ 放行（fail-open，debug 日志）；服务在位
        // 但查询抛异常 → DENY TOKEN_REVOKED（fail-closed）。
        val callerJti = req.context?.callerJti?.trim()?.takeIf { it.isNotEmpty() }
        if (callerJti != null) {
            val blacklistService = runCatching { tokenBlacklistServiceProvider?.ifAvailable }.getOrNull()
            if (blacklistService == null) {
                logger.debug("PDP jti 吊销核验跳过：无 token 黑名单服务 caller_jti={}", callerJti)
            } else {
                val jtiRevoked = try {
                    blacklistService.isBlacklisted(callerJti)
                } catch (ex: Exception) {
                    logger.debug("PDP jti 黑名单查询异常，fail-closed 拒绝 caller_jti={}", callerJti, ex)
                    true
                }
                if (jtiRevoked) {
                    return finish(
                        decisionId, req, agentUuid, targetSubject.membershipUuid,
                        ProgrammaticDecisionResp(
                            decisionId = decisionId,
                            allowed = false,
                            decision = "DENY",
                            reasonCode = "TOKEN_REVOKED",
                            reasonMessage = "调用方令牌已被吊销",
                            evaluatedLayers = evaluatedLayers
                        )
                    )
                }
            }
        }

        // 门禁 3：调用方 API Key 实时状态 + 受限 PAT 角色裁切（Review Focus 2）。
        // 查无 / 非活跃 → DENY API_KEY_REVOKED；role_scope=custom 且活跃 → 生效角色 =
        // PAT effective_role_ids ∩ 主体角色，后续权限码与 findMatchingRules 的 roleIds
        // 同源取裁切后集合（受限 PAT 不得借用主体全量角色）。无 API Key 服务可用视为
        // 「无法核验」→ 放行（与门禁 2 无服务时同一 fail-open 语义）。
        val callerApiKeyUuid = req.context?.callerApiKeyUuid?.trim()?.takeIf { it.isNotEmpty() }
        var patTrimmedRoleIds: Set<Long>? = null
        if (callerApiKeyUuid != null) {
            val apiKeyService = runCatching { personalApiKeyServiceProvider?.ifAvailable }.getOrNull()
            if (apiKeyService == null) {
                logger.debug("PDP API Key 状态核验跳过：无 personal API key 服务 caller_api_key_uuid={}", callerApiKeyUuid)
            } else {
                // 查询异常与查无/非活跃同一出口：fail-closed DENY（fix round 1，与门禁 2 同构）
                val liveStatus = try {
                    apiKeyService.getApiKeyLiveStatus(callerApiKeyUuid)
                } catch (ex: Exception) {
                    logger.debug("PDP API Key 状态查询异常，fail-closed 拒绝 caller_api_key_uuid={}", callerApiKeyUuid, ex)
                    null
                }
                if (liveStatus == null || !liveStatus.active) {
                    return finish(
                        decisionId, req, agentUuid, targetSubject.membershipUuid,
                        ProgrammaticDecisionResp(
                            decisionId = decisionId,
                            allowed = false,
                            decision = "DENY",
                            reasonCode = "API_KEY_REVOKED",
                            reasonMessage = "调用方 API Key 不存在或已被吊销",
                            evaluatedLayers = evaluatedLayers
                        )
                    )
                }
                if (liveStatus.roleScope == "custom" && targetSubject.membershipId != null) {
                    val patRoleIds = toolAuthzRepository.resolveRoleIdsByUuids(tenantId, liveStatus.effectiveRoleIds)
                    val membershipRoleIds =
                        toolAuthzRepository.findRoleIdsByMembership(tenantId, targetSubject.membershipId)
                    patTrimmedRoleIds = membershipRoleIds.intersect(patRoleIds)
                }
            }
        }

        // 装载：受限 PAT 生效时角色/权限同源取裁切集；否则按主体全量（既有行为）
        val userPerms = if (patTrimmedRoleIds != null) {
            toolAuthzRepository.findPermissionCodesByRoleIds(tenantId, patTrimmedRoleIds).toSet()
        } else {
            targetSubject.membershipId?.let { toolAuthzRepository.findPermissionCodesByMembership(tenantId, it) }
                ?: emptySet()
        }
        val roleIds = patTrimmedRoleIds
            ?: targetSubject.membershipId?.let { toolAuthzRepository.findRoleIdsByMembership(tenantId, it) }
            ?: emptySet()
        val orgIds = targetSubject.membershipId?.let { toolAuthzRepository.findOrgIdsByMembership(tenantId, it) }
            ?: emptySet()

        val rules = if (targetSubject.membershipId != null) {
            toolAuthzRepository.findMatchingRules(tenantId, toolName, agent?.id, targetSubject.membershipId, roleIds, orgIds)
        } else {
            emptyList()
        }
        if (rules.any { it.effect == "DENY" }) {
            return finish(
                decisionId, req, agentUuid, targetSubject.membershipUuid,
                ProgrammaticDecisionResp(
                    decisionId = decisionId,
                    allowed = false,
                    decision = "DENY",
                    reasonCode = "TOOL_POLICY_DENIED",
                    reasonMessage = "工具显式授权策略拒绝: $toolName",
                    effectiveAutonomyLevel = autonomyWire,
                    evaluatedLayers = evaluatedLayers
                )
            )
        }
        // 逐工具 HITL：显式规则 REQUIRE_APPROVAL 不放宽已注册工具的 RBAC required_permission 门槛，
        // 仅在 RBAC 通过（或未注册出站工具存在显式规则）后强制进入第 5 层的 Mandate / 审批单闭环；
        // 优先级 DENY > REQUIRE_APPROVAL > ALLOW。
        approvalRule = rules.firstOrNull { it.effect == EFFECT_REQUIRE_APPROVAL }
        allowRule = rules.firstOrNull { it.effect == "ALLOW" }
        val authorities: Collection<GrantedAuthority> = userPerms.map(::SimpleGrantedAuthority)
        val rbacCheck = toolAuthorizationService.evaluate(tenantId, toolName, authorities)
        val unknownToolMode = brokerPolicy?.unknownToolMode ?: AgentBrokerPolicy.UNKNOWN_TOOL_POLICY_FALLBACK

        var toolDynamicFallback = false
        if (allowRule == null) {
            when (rbacCheck) {
                is ToolAuthorization.Allowed -> Unit
                is ToolAuthorization.Denied -> {
                    if (rbacCheck.reason == ToolAuthorizationService.REASON_TOOL_NOT_FOUND) {
                        if (approvalRule != null) {
                            Unit
                        } else if (unknownToolMode == AgentBrokerPolicy.UNKNOWN_TOOL_DENY_BY_DEFAULT) {
                            return finish(
                                decisionId, req, agentUuid, targetSubject.membershipUuid,
                                ProgrammaticDecisionResp(
                                    decisionId = decisionId,
                                    allowed = false,
                                    decision = "DENY",
                                    reasonCode = "TOOL_NOT_REGISTERED",
                                    reasonMessage = "高敏策略 DENY_BY_DEFAULT 拒绝未注册动态工具: $toolName",
                                    effectiveAutonomyLevel = autonomyWire,
                                    evaluatedLayers = evaluatedLayers
                                )
                            )
                        } else if (denyUnregistered) {
                            return finish(
                                decisionId, req, agentUuid, targetSubject.membershipUuid,
                                ProgrammaticDecisionResp(
                                    decisionId = decisionId,
                                    allowed = false,
                                    decision = "DENY",
                                    reasonCode = "TOOL_AUTHZ_NOT_GRANTED",
                                    reasonMessage = "工具未注册且无显式授权: $toolName",
                                    effectiveAutonomyLevel = autonomyWire,
                                    evaluatedLayers = evaluatedLayers
                                )
                            )
                        } else {
                            toolDynamicFallback = true
                        }
                    } else {
                        return finish(
                            decisionId, req, agentUuid, targetSubject.membershipUuid,
                            ProgrammaticDecisionResp(
                                decisionId = decisionId,
                                allowed = false,
                                decision = "DENY",
                                reasonCode = rbacCheck.reason,
                                reasonMessage = "RBAC 权限校验拒绝: ${rbacCheck.reason}",
                                effectiveAutonomyLevel = autonomyWire,
                                evaluatedLayers = evaluatedLayers
                            )
                        )
                    }
                }
            }
        }

        // 4. Layer: ABAC + BUDGET（统一分层 PDP）
        evaluatedLayers += "ABAC"
        evaluatedLayers += "BUDGET"
        // 自主度派生审批规则（L1_SUPERVISED + write 及以上）与边界 requires_approval
        // 均为 agent 路径专属；人类路径只允许策略（PDP）驱动 HITL。
        var requiresApproval = approvalRule != null || agentInvolved && (
            actionCandidates.any { mergedBoundary.requiresApproval(it) } ||
                (effectiveAutonomy == AgentAutonomyLevel.L1_SUPERVISED && riskLevel in WRITE_OR_HIGHER_RISKS)
            )
        var approvalReason = when {
            approvalRule != null -> "TOOL_POLICY_REQUIRE_APPROVAL"
            !agentInvolved -> null
            actionCandidates.any { mergedBoundary.requiresApproval(it) } -> "BOUNDARY_REQUIRES_APPROVAL"
            effectiveAutonomy == AgentAutonomyLevel.L1_SUPERVISED && riskLevel in WRITE_OR_HIGHER_RISKS ->
                if (isExternalLowTrust && rawAutonomy.rank > AgentAutonomyLevel.L1_SUPERVISED.rank) {
                    "EXTERNAL_CHANNEL_AUTONOMY_CAPPED_APPROVAL_REQUIRED"
                } else {
                    "L1_SUPERVISED_WRITE_APPROVAL_REQUIRED"
                }
            else -> null
        }
        var obligations: Map<String, Any?>? = null

        val pdp = runCatching { policyDecisionServiceProvider?.ifAvailable }.getOrNull()
        if (pdp != null) {
            val agentMap = buildMap<String, Any?> {
                agent?.uuid?.let { put("agent_id", it) }
                autonomyWire?.let { put("autonomy_level", it) }
                put("tool_name", toolName)
                toolCategory?.let { put("tool_category", it) }
                put("risk_level", riskLevel)
                if (mergedBoundary.deniedActions.isNotEmpty()) put("denied_actions", mergedBoundary.deniedActions)
                if (mergedBoundary.requiresApprovalFor.isNotEmpty()) put("requires_approval_for", mergedBoundary.requiresApprovalFor)
                maxClass?.let { put("max_data_classification", it) }
                if (mergedBoundary.budgets.isNotEmpty()) put("budgets", mergedBoundary.budgets)
            }
            val envMap = buildMap<String, Any?> {
                req.context?.bizRef?.takeIf { it.isNotBlank() }?.let { put("biz_ref", it) }
                req.context?.sessionUuid?.takeIf { it.isNotBlank() }?.let { put("session_uuid", it) }
                put("entry_channel", entryChannel)
                put("interaction_mode", interactionMode)
                callerClientId?.let { put("caller_client_id", it) }
                clientTrustLevel?.let { put("client_trust_level", it) }
                req.context?.delegationMode?.takeIf { it.isNotBlank() }?.let { put("delegation_mode", it) }
            }
            val resAttrs = buildMap<String, Any?> {
                req.resource?.attributes?.let { putAll(it) }
                put("tool_name", toolName)
                toolCategory?.let { put("tool_category", it) }
                put("risk_level", riskLevel)
                req.tool.targetHost?.takeIf { it.isNotBlank() }?.let { put("target_host", it) }
                reqClass?.let { put("classification", it) }
            }
            val effectiveAction = req.action?.trim()?.takeIf { it.isNotEmpty() } ?: toolName
            val explicitAuths = if (allowRule != null || approvalRule != null || toolDynamicFallback) {
                (userPerms + "PERM_$effectiveAction").distinct()
            } else {
                userPerms
            }
            val pdpDecision = pdp.decide(
                AuthorizationRequest(
                    tenantId = tenantId,
                    spaceId = agent?.spaceId?.takeIf { it > 0L } ?: RequestContext.getSpaceId(),
                    subject = SubjectDescriptor(userId = targetSubject.membershipId ?: 0L),
                    action = effectiveAction,
                    resource = ResourceDescriptor(
                        type = req.resource?.type ?: "agent_tool",
                        uuid = req.resource?.uuid ?: toolName,
                        attributes = resAttrs
                    ),
                    environment = envMap,
                    agent = agentMap,
                    actionArgs = req.actionArgs ?: emptyMap(),
                    explicitAuthorities = explicitAuths
                )
            )
            obligations = pdpDecision.obligations.takeIf { it.isNotEmpty() }
            when (pdpDecision.remediation) {
                RemediationTypeEnum.ALLOW -> Unit
                RemediationTypeEnum.APPROVAL_REQUIRED -> {
                    requiresApproval = true
                    approvalReason = pdpDecision.reasonCode ?: pdpDecision.reason ?: "PDP_APPROVAL_REQUIRED"
                }
                RemediationTypeEnum.BUDGET_EXCEEDED -> {
                    val retryAfter = (pdpDecision.remediationData["retry_after_seconds"] as? Number)?.toLong()
                    return finish(
                        decisionId, req, agentUuid, targetSubject.membershipUuid,
                        ProgrammaticDecisionResp(
                            decisionId = decisionId,
                            allowed = false,
                            decision = RemediationTypeEnum.BUDGET_EXCEEDED.name,
                            reasonCode = pdpDecision.reasonCode ?: "BUDGET_EXCEEDED",
                            reasonMessage = pdpDecision.reason ?: "数字员工行为预算超限",
                            effectiveAutonomyLevel = autonomyWire,
                            obligations = obligations,
                            remediation = ProgrammaticRemediation(
                                type = RemediationTypeEnum.BUDGET_EXCEEDED.name,
                                retryAfterSeconds = retryAfter
                            ),
                            evaluatedLayers = evaluatedLayers
                        )
                    )
                }
                RemediationTypeEnum.CONSENT_REQUIRED -> {
                    return finish(
                        decisionId, req, agentUuid, targetSubject.membershipUuid,
                        ProgrammaticDecisionResp(
                            decisionId = decisionId,
                            allowed = false,
                            decision = RemediationTypeEnum.CONSENT_REQUIRED.name,
                            reasonCode = pdpDecision.reasonCode ?: "CONSENT_REQUIRED",
                            reasonMessage = pdpDecision.reason ?: "需要用户完成第三方出站授权",
                            effectiveAutonomyLevel = autonomyWire,
                            obligations = obligations,
                            remediation = ProgrammaticRemediation(
                                type = RemediationTypeEnum.CONSENT_REQUIRED.name,
                                consentUrl = pdpDecision.remediationData["consent_url"]?.toString(),
                                providerCode = pdpDecision.remediationData["provider_code"]?.toString()
                            ),
                            evaluatedLayers = evaluatedLayers
                        )
                    )
                }
                RemediationTypeEnum.DENY -> {
                    return finish(
                        decisionId, req, agentUuid, targetSubject.membershipUuid,
                        ProgrammaticDecisionResp(
                            decisionId = decisionId,
                            allowed = false,
                            decision = RemediationTypeEnum.DENY.name,
                            reasonCode = pdpDecision.reasonCode ?: "POLICY_DENIED",
                            reasonMessage = pdpDecision.reason ?: "统一策略决策拒绝",
                            effectiveAutonomyLevel = autonomyWire,
                            obligations = obligations,
                            evaluatedLayers = evaluatedLayers
                        )
                    )
                }
            }
        }

        // 5. Layer: HITL（Mandate 核销或审批单生成 + non_interactive 熔断）
        if (requiresApproval) {
            evaluatedLayers += "HITL"
            val approvalSvc = runCatching { approvalServiceProvider?.ifAvailable }.getOrNull()
            val mandateTok = req.mandateToken?.trim()?.takeIf { it.isNotEmpty() }
            if (mandateTok != null && approvalSvc != null) {
                when (approvalSvc.verifyAndConsumeMandate(tenantId, mandateTok, toolName, req.actionArgs)) {
                    MandateVerifyResult.VALID_CONSUMED -> {
                        return finish(
                            decisionId, req, agentUuid, targetSubject.membershipUuid,
                            ProgrammaticDecisionResp(
                                decisionId = decisionId,
                                allowed = true,
                                decision = "ALLOW",
                                effectiveAutonomyLevel = autonomyWire,
                                obligations = mergeAllowObligations(
                                    tenantId, req, targetSubject, agentInvolved, mergedBoundary, obligations
                                ),
                                evaluatedLayers = evaluatedLayers
                            )
                        )
                    }
                    MandateVerifyResult.ARGS_MISMATCH -> {
                        return finish(
                            decisionId, req, agentUuid, targetSubject.membershipUuid,
                            ProgrammaticDecisionResp(
                                decisionId = decisionId,
                                allowed = false,
                                decision = "DENY",
                                reasonCode = "MANDATE_ARGS_MISMATCH",
                                reasonMessage = "Execution Mandate 参数哈希校验不匹配，疑似参数篡改",
                                effectiveAutonomyLevel = autonomyWire,
                                evaluatedLayers = evaluatedLayers
                            )
                        )
                    }
                    MandateVerifyResult.INVALID_OR_EXPIRED -> {
                        return finish(
                            decisionId, req, agentUuid, targetSubject.membershipUuid,
                            ProgrammaticDecisionResp(
                                decisionId = decisionId,
                                allowed = false,
                                decision = "DENY",
                                reasonCode = "MANDATE_INVALID_OR_EXPIRED",
                                reasonMessage = "Execution Mandate 无效、已消费或已过期",
                                effectiveAutonomyLevel = autonomyWire,
                                evaluatedLayers = evaluatedLayers
                            )
                        )
                    }
                }
            }

            // 同步无人值守批处理：不创建悬空审批单，直接 fail-closed
            if (interactionMode == "non_interactive") {
                return finish(
                    decisionId, req, agentUuid, targetSubject.membershipUuid,
                    ProgrammaticDecisionResp(
                        decisionId = decisionId,
                        allowed = false,
                        decision = "APPROVAL_REQUIRED",
                        reasonCode = "NON_INTERACTIVE_APPROVAL_REQUIRED",
                        reasonMessage = "当前动作需要人工审批，但调用方声明 interaction_mode=non_interactive",
                        effectiveAutonomyLevel = autonomyWire,
                        obligations = obligations,
                        remediation = ProgrammaticRemediation(
                            type = "APPROVAL_REQUIRED",
                            sodEnforced = true,
                            argsSha256 = approvalSvc?.canonicalSha256(req.actionArgs)
                        ),
                        evaluatedLayers = evaluatedLayers
                    )
                )
            }

            val isDelegated = targetSubject.isHumanDelegated
            val ownerMembershipId = agent?.ownerUserId?.let { ownerIdentityId ->
                runCatching {
                    membershipRepositoryProvider?.ifAvailable
                        ?.listActiveMembershipsByIdentity(ownerIdentityId)
                        ?.firstOrNull { it.tenantId == tenantId }
                        ?.id
                }.getOrNull()
            }
            val onBehalfOfMembershipId = if (isDelegated) targetSubject.membershipId else null
            // Task 9：委托请求优先路由「代表成员的部门 leader」；解析失败回退 agent owner
            val deptLeaderId = onBehalfOfMembershipId?.let { onBehalfOfId ->
                deptLeaderResolverProvider?.ifAvailable?.resolve(tenantId, onBehalfOfId)
            }
            val agentMembershipId = agent?.let(agentIdentityRepository::resolveAgentMembershipId) ?: 0L
            val requestedRouting = when {
                deptLeaderId != null -> AgentActionApprovalService.ROUTING_DEPARTMENT_LEADER
                isDelegated && riskLevel != "destructive" -> "ON_BEHALF_OF_USER"
                else -> "OWNER_OR_POLICY_ROLE"
            }
            val approval = approvalSvc?.createOrReusePending(
                tenantId = tenantId,
                agentId = agent?.id,
                agentUuid = agent?.uuid ?: agentUuid,
                requesterMembershipId = if (agentMembershipId > 0L) agentMembershipId else (targetSubject.membershipId ?: 0L),
                requesterMembershipUuid = agent?.uuid ?: agentUuid ?: targetSubject.membershipUuid.orEmpty(),
                onBehalfOfMembershipId = onBehalfOfMembershipId,
                onBehalfOfMembershipUuid = if (isDelegated) targetSubject.membershipUuid else null,
                expectedApproverMembershipId = deptLeaderId ?: ownerMembershipId,
                toolName = toolName,
                providerCode = target?.providerCode ?: allowRule?.outboundProviderCode ?: approvalRule?.outboundProviderCode,
                actionArgs = req.actionArgs,
                reason = approvalReason,
                bizRef = req.context?.bizRef,
                callId = req.context?.callId,
                approverRouting = requestedRouting
            )
            // Fix round 1：响应标签取自实际返回的审批行（approve 强校验以落库 routing
            // 为准，标签与执行必须一致）；行缺席（审批服务不可用）时回退本次计算值。
            // 复用旧行时标签可能旧于 fresh 计算——这是如实陈旧，不是绕过。
            val approverRouting = approval?.approverRouting ?: requestedRouting
            return finish(
                decisionId, req, agentUuid, targetSubject.membershipUuid,
                ProgrammaticDecisionResp(
                    decisionId = decisionId,
                    allowed = false,
                    decision = "APPROVAL_REQUIRED",
                    reasonCode = approvalReason ?: "APPROVAL_REQUIRED",
                    reasonMessage = "高风险或受监管动作需要人工审批后凭 Execution Mandate 放行",
                    effectiveAutonomyLevel = autonomyWire,
                    obligations = obligations,
                    remediation = ProgrammaticRemediation(
                        type = "APPROVAL_REQUIRED",
                        approvalId = approval?.uuid,
                        approvalUrl = approval?.uuid?.let { "/approvals/$it" },
                        approverRouting = approverRouting,
                        sodEnforced = true,
                        argsSha256 = approval?.actionArgsHash ?: approvalSvc?.canonicalSha256(req.actionArgs)
                    ),
                    evaluatedLayers = evaluatedLayers
                )
            )
        }

        return finish(
            decisionId, req, agentUuid, targetSubject.membershipUuid,
            ProgrammaticDecisionResp(
                decisionId = decisionId,
                allowed = true,
                decision = "ALLOW",
                effectiveAutonomyLevel = autonomyWire,
                obligations = mergeAllowObligations(
                    tenantId, req, targetSubject, agentInvolved, mergedBoundary, obligations
                ),
                evaluatedLayers = evaluatedLayers
            )
        )
    }

    // ===================== ALLOW obligations 归并（UTIS v1 Task 10，§4.5） =====================

    /**
     * ALLOW 出口统一归并 `obligations`（常规 ALLOW 与 mandate 核销两个出口共用）：
     * - PDP 未知义务键原样保留（kernel 已设的键不得丢弃）；
     * - `data_scope`：员工有效范围（[buildAllowDataScope]：permissionService ∩ Agent
     *   委托上限）与 PDP / 已有 data_scope 按「只严不宽」归并；**恒发射**（subject
     *   uuid 不可解析时 self 兜底、只带已解析键）——ALLOW 绝不丢 `data_scope`；
     * - `mask_fields`：PDP 值 ∪ 工具 `default_obligations.mask_fields`（恒字符串数组）；
     * - `max_rows`：在场值取最小（0 在场即 0；非整数/越界忽略，与消费端同款防御）。
     *
     * 工具 `default_obligations` 只采信 `mask_fields` / `max_rows`——工具自报的
     * `data_scope` 一律不采信（清单由外部提供方推送，不得借它扩大数据范围，fail-closed）。
     */
    private fun mergeAllowObligations(
        tenantId: Long,
        req: ProgrammaticDecisionReq,
        targetSubject: ResolvedSubject,
        agentInvolved: Boolean,
        mergedBoundary: AgentBoundary,
        pdpObligations: Map<String, Any?>?
    ): Map<String, Any?>? {
        val merged = LinkedHashMap<String, Any?>()
        pdpObligations?.forEach { (key, value) ->
            if (key !in MERGED_OBLIGATION_KEYS) merged[key] = value
        }

        // 工具默认义务（repository 内防御解析：畸形 JSON 视为缺席）
        val toolDefaults = runCatching {
            toolProviderRepository?.findToolDefaultObligations(tenantId, req.tool.name.trim())
        }.getOrNull().orEmpty()

        // 1. 员工范围 ∩ 2. Agent 委托上限 → 3. 与 PDP 已下发 data_scope 取更严
        val computedScope = buildAllowDataScope(tenantId, targetSubject, agentInvolved, mergedBoundary)
        val finalScope = dataScopeMapOf(pdpObligations?.get("data_scope"))
            ?.let { tightenDataScopeObjects(computedScope, it) }
            ?: computedScope
        merged["data_scope"] = finalScope

        val maskFields = LinkedHashSet<String>()
        maskFields += stringListValues(pdpObligations?.get("mask_fields"))
        maskFields += stringListValues(toolDefaults["mask_fields"])
        if (maskFields.isNotEmpty()) merged["mask_fields"] = maskFields.toList()

        listOfNotNull(
            intValueOf(pdpObligations?.get("max_rows")),
            intValueOf(toolDefaults["max_rows"])
        ).minOrNull()?.let { merged["max_rows"] = it }

        return merged.takeIf { it.isNotEmpty() }
    }

    /**
     * 计算 ALLOW 的基础 `data_scope`（§4.5 契约：`type` 小写 + 两个 subject uuid +
     * 层级/自定义档附带 `org_uuids`；`deptIds` 已是组织 uuid 串——UUID-only）。
     *
     * 恒返回非 null——ALLOW 绝不丢 `data_scope`；subject uuid 任一解析不到时按
     * `self` 兜底、只带已解析的 uuid 键（未解析键整体省略）。
     *
     * fail-closed：
     * - 权限服务缺席（无 bean）/ 无 membership / 查询异常 → `type=self`（debug/warn
     *   日志），绝不 all、绝不让异常把 ALLOW 变 500；
     * - Agent 白名单交集为空 / `max_data_scope` 非法 → 整体降 `self`；
     * - 层级档交出真子集 → `type=custom` + 交集 `org_uuids`；
     * - **不变式（fix round 1）**：集合档（dept_and_sub/dept_only/custom）必须带
     *   非空 `org_uuids`，否则整体降 `self`（如员工 ALL × 上限 dept_and_sub、异常的
     *   空组织集层级档）——杜绝 PEP 把缺 `org_uuids` 的集合档执行成「无部门过滤」。
     */
    private fun buildAllowDataScope(
        tenantId: Long,
        targetSubject: ResolvedSubject,
        agentInvolved: Boolean,
        mergedBoundary: AgentBoundary
    ): Map<String, Any?> {
        val membershipId = targetSubject.membershipId
        // verified 的 uuid 是真实 membership uuid；未验证路径（jwt.sub 回落 / agent 自身）
        // 经在册查询解析真实 membership uuid，杜绝把用户名/agent uuid 误标为 membership uuid
        val membershipUuid = targetSubject.membershipUuid?.takeIf { targetSubject.membershipUuidVerified }
            ?: membershipId?.let { runCatching { toolAuthzRepository.resolveSubjectUuid("USER", it) }.getOrNull() }
        val identityUuid = membershipId?.let {
            runCatching { toolAuthzRepository.resolveIdentityUuidByMembershipId(it) }.getOrNull()
        }
        if (membershipUuid.isNullOrBlank() || identityUuid.isNullOrBlank()) {
            logger.debug(
                "PDP data_scope subject uuid 部分不可解析，self 兜底只带已解析键 membership_id={} tenant={}",
                membershipId, tenantId
            )
        }

        // 1. 员工有效数据范围（缺席/无 membership/异常 → self 兜底）
        val permissionService = runCatching { permissionServiceProvider?.ifAvailable }.getOrNull()
        val scope: DataScopeResult = when {
            permissionService == null -> {
                logger.debug("PDP data_scope 降级 self：权限服务不可用 membership={}", membershipUuid)
                DataScopeResult(type = DataScopeEnum.SELF)
            }
            membershipId == null -> {
                logger.debug("PDP data_scope 降级 self：主体无 membership membership={}", membershipUuid)
                DataScopeResult(type = DataScopeEnum.SELF)
            }
            else -> try {
                permissionService.getUserDataScope(membershipId)
            } catch (ex: Exception) {
                logger.warn("PDP data_scope 解析异常，fail-closed 降级 self membership={}", membershipUuid, ex)
                DataScopeResult(type = DataScopeEnum.SELF)
            }
        }
        var type = scope.type?.wireValue()?.trim()?.lowercase()?.takeIf { it.isNotBlank() } ?: "self"
        // subject uuid 任一不可解析 → 降 self 兜底（§4.5 self 语义依赖 subject_identity_uuid），
        // 但绝不丢整个 data_scope——恒发射，只带已解析的 uuid 键（fix round 1）
        if (membershipUuid.isNullOrBlank() || identityUuid.isNullOrBlank()) {
            type = AgentBoundary.DATA_SCOPE_FAIL_CLOSED
        }
        var orgs: List<String> =
            if (type in SET_BEARING_DATA_SCOPES) scope.deptIds.filter { it.isNotBlank() }.distinct() else emptyList()

        // 2. Agent 委托上限（只严不宽）
        if (agentInvolved) {
            val cap = mergedBoundary.maxDataScope?.trim()?.lowercase()?.takeIf { it.isNotBlank() }
            if (cap != null) {
                val capRank = AgentBoundary.dataScopeRank(cap)
                if (capRank == null) {
                    logger.warn("PDP data_scope 边界 max_data_scope 非法，fail-closed self: cap={}", cap)
                    type = AgentBoundary.DATA_SCOPE_FAIL_CLOSED
                } else if (capRank > 0) {
                    type = if (type == "custom") {
                        // custom 的严度即其组织集、秩表无法表达：非 all 上限一律 fail-closed self
                        AgentBoundary.DATA_SCOPE_FAIL_CLOSED
                    } else {
                        var tightened = AgentBoundary.tightenDataScope(type, cap)?.lowercase() ?: type
                        if (type == "dept_and_sub" && tightened == "dept_only") {
                            // 层级降档（本部门及子 → 仅本部门）：组织集收窄到主组织，
                            // 否则已展开的子树集会让 dept_only 上限形同虚设
                            val primary = scope.orgId?.trim()?.takeIf { it.isNotBlank() }
                            if (primary != null && orgs.contains(primary)) {
                                orgs = listOf(primary)
                            } else {
                                logger.debug("PDP data_scope 层级降档缺主组织，fail-closed self: membership={}", membershipUuid)
                                tightened = AgentBoundary.DATA_SCOPE_FAIL_CLOSED
                            }
                        }
                        tightened
                    }
                }
            }
            if (type == AgentBoundary.DATA_SCOPE_FAIL_CLOSED) orgs = emptyList()

            // 白名单交集（空集 = 不限制）。升格 custom + 白名单只允许 base=all
            //（all 无组织集语义，白名单即全部可见组织）；集合档异常缺组织集时
            // fail-closed self，绝不借白名单升格（fix round 1）。
            val whitelist = mergedBoundary.allowedOrgUuids
            if (whitelist.isNotEmpty() && type != AgentBoundary.DATA_SCOPE_FAIL_CLOSED) {
                when {
                    type == "all" -> {
                        type = "custom"
                        orgs = whitelist.sorted()
                    }
                    orgs.isEmpty() -> {
                        logger.debug(
                            "PDP data_scope 集合档缺组织集，fail-closed 降 self（白名单不升格）: membership={}", membershipUuid
                        )
                        type = AgentBoundary.DATA_SCOPE_FAIL_CLOSED
                    }
                    else -> {
                        val intersected = AgentBoundary.intersectOrgUuids(orgs.toSet(), whitelist)
                        if (intersected.isEmpty()) {
                            logger.debug("PDP data_scope 白名单交集为空，fail-closed 降 self: membership={}", membershipUuid)
                            type = AgentBoundary.DATA_SCOPE_FAIL_CLOSED
                            orgs = emptyList()
                        } else {
                            val narrowed = orgs.size > intersected.size
                            orgs = orgs.filter { it in intersected }
                            if (narrowed && type != "custom") type = "custom"
                        }
                    }
                }
            }
        }

        // 终检不变式（fix round 1）：集合档必须带非空 org_uuids，否则整体降 self。
        // 兜住「员工 ALL × 上限 dept_and_sub/dept_only（无白名单，组织集无处展开）」
        // 与「异常空组织集层级档」等所有路径。
        if (type in SET_BEARING_DATA_SCOPES && orgs.isEmpty()) {
            logger.debug(
                "PDP data_scope 集合档缺组织集，fail-closed 降 self: type={} membership={}", type, membershipUuid
            )
            type = AgentBoundary.DATA_SCOPE_FAIL_CLOSED
        }

        return dataScopeObject(type, membershipUuid, identityUuid, orgs)
    }

    /**
     * 两个 data_scope 对象按「只严不宽」归并（PDP 已下发 vs 本内核计算值）：
     * - `type` 走 [AgentBoundary.tightenDataScope]（任一侧为 custom 时走组织集交集
     *   语义——custom 的严度即其集合，秩表无法表达）；
     * - `org_uuids` 走 [AgentBoundary.intersectOrgUuids]（空集 = 不限制）；层级档交出
     *   真子集 → `custom` + 交集；
     * - 归并结果为空集层级档 → 整体降 `self`；
     * - subject uuids 取本内核计算值（权威），缺失时回落 PDP 侧。
     */
    private fun tightenDataScopeObjects(base: Map<String, Any?>, over: Map<String, Any?>): Map<String, Any?> {
        val baseType = dataScopeTypeOf(base)
        val overType = dataScopeTypeOf(over)
        val membershipUuid = stringOrNull(base["subject_membership_uuid"])
            ?: stringOrNull(over["subject_membership_uuid"])
        val identityUuid = stringOrNull(base["subject_identity_uuid"])
            ?: stringOrNull(over["subject_identity_uuid"])

        if (baseType == "custom" || overType == "custom") {
            val baseOrgs = if (baseType in SET_BEARING_DATA_SCOPES) stringListValues(base["org_uuids"]) else emptyList()
            val overOrgs = if (overType in SET_BEARING_DATA_SCOPES) stringListValues(over["org_uuids"]) else emptyList()
            val intersected = AgentBoundary.intersectOrgUuids(baseOrgs.toSet(), overOrgs.toSet())
            return if (intersected.isEmpty()) {
                dataScopeObject("self", membershipUuid, identityUuid, emptyList())
            } else {
                val orgs = baseOrgs.filter { it in intersected }.ifEmpty { overOrgs.filter { it in intersected } }
                    .ifEmpty { intersected.sorted() }
                dataScopeObject("custom", membershipUuid, identityUuid, orgs)
            }
        }

        val type = AgentBoundary.tightenDataScope(baseType, overType)?.lowercase() ?: AgentBoundary.DATA_SCOPE_FAIL_CLOSED
        val orgs: List<String> = when (type) {
            "self" -> emptyList()
            "all" -> emptyList()
            else -> {
                val baseOrgs = if (baseType == type) stringListValues(base["org_uuids"]) else emptyList()
                val overOrgs = if (overType == type) stringListValues(over["org_uuids"]) else emptyList()
                val intersected = AgentBoundary.intersectOrgUuids(baseOrgs.toSet(), overOrgs.toSet())
                if (intersected.isEmpty()) {
                    return dataScopeObject("self", membershipUuid, identityUuid, emptyList())
                }
                val restricted = baseOrgs.ifEmpty { overOrgs }
                val merged = restricted.filter { it in intersected }.ifEmpty { intersected.sorted() }
                // 交集为层级集的真子集 → custom（§4.5 交集规则）
                if (restricted.isNotEmpty() && intersected.size < restricted.size) return dataScopeObject(
                    "custom", membershipUuid, identityUuid, merged
                )
                merged
            }
        }
        return dataScopeObject(type, membershipUuid, identityUuid, orgs)
    }

    /** 组装 §4.5 `data_scope` wire 对象（`self` 不带 `org_uuids`）。 */
    private fun dataScopeObject(
        type: String,
        membershipUuid: String?,
        identityUuid: String?,
        orgs: List<String>
    ): Map<String, Any?> = buildMap {
        put("type", type)
        membershipUuid?.let { put("subject_membership_uuid", it) }
        identityUuid?.let { put("subject_identity_uuid", it) }
        if (type in SET_BEARING_DATA_SCOPES && orgs.isNotEmpty()) put("org_uuids", orgs)
    }

    /** 防御读取 data_scope 对象（非 map / 缺 type / 空 map → 视为未下发）。 */
    private fun dataScopeMapOf(raw: Any?): Map<String, Any?>? {
        val map = (raw as? Map<*, *>)?.takeIf { it.isNotEmpty() } ?: return null
        val converted = LinkedHashMap<String, Any?>()
        map.forEach { (key, value) -> key?.toString()?.let { converted[it] = value } }
        return converted.takeIf { dataScopeTypeOf(it).isNotBlank() }
    }

    private fun dataScopeTypeOf(scope: Map<String, Any?>): String =
        (scope["type"] as? String)?.trim()?.lowercase()?.takeIf { it.isNotBlank() } ?: ""

    private fun stringOrNull(value: Any?): String? = (value as? String)?.trim()?.takeIf { it.isNotBlank() }

    /** 仅接受字符串数组（消费端解析器对非数组 mask_fields 抛异常，发射侧同款约束）。 */
    private fun stringListValues(value: Any?): List<String> =
        (value as? List<*>)?.mapNotNull { (it as? String)?.trim()?.takeIf { s -> s.isNotEmpty() } }.orEmpty()

    /** 整数防御解析（0 合法且必须 honored；负数/非整数/越界忽略——消费端同款规则）。 */
    private fun intValueOf(value: Any?): Int? {
        val number = value as? Number ?: return null
        val long = number.toLong()
        return if (long in 0..Int.MAX_VALUE && number.toDouble() % 1.0 == 0.0) long.toInt() else null
    }

    private data class ResolvedSubject(
        val membershipId: Long?,
        val membershipUuid: String?,
        val isHumanDelegated: Boolean,
        /** uuid 是否为可核验的 membership uuid（显式 subject / 预置 target / membership_uuid claim）。 */
        val membershipUuidVerified: Boolean = false
    )

    /**
     * 解析请求显式指定的主体 membership uuid（body `subject_membership_uuid`；
     * Task 9 人类路径主体守卫与 Task 11 复用同一入口）。
     */
    open fun resolveSubjectMembershipUuid(req: ProgrammaticDecisionReq, jwt: Jwt?): String? =
        req.subjectMembershipUuid?.trim()?.takeIf { it.isNotEmpty() }

    /**
     * 当前调用方是否为注册 Broker 应用（`agent_broker_policy.enabled=true`）。
     *
     * 判定与内部 [resolveCallerBrokerPolicy] 同一查询（`client_id` claim，`azp` 回落），
     * 不重复实现；Task 11 修复：bridge proxy-invoke 执行点的显式 agent/主体命名仅放行
     * 注册 Broker 与 JWT 自认，本方法是其唯一判定出口。只读判定，不改决策逻辑。
     */
    open fun isBrokerCaller(jwt: Jwt?): Boolean = resolveCallerBrokerPolicy(jwt) != null

    /**
     * 人类路径主体守卫（Task 9）：显式主体仅允许
     * - 注册 Broker 应用代查（[brokerPolicy] 非空），
     * - tool_pep_policy 调用方的 PDP 代查（[toolPepPolicy].allowPdpDelegatedCheck=true，
     *   Task 8；提供方白名单越权由调用处 0c 探测守卫另行把守），或
     * - 调用方本人主体（JWT `membership_uuid` 精确相等，或按 resolveTargetSubject
     *   同一派生——`membership_id` / `user_id` claim——内部 id 相等）。
     */
    private fun isSubjectAllowedForCaller(
        explicitSubjectUuid: String,
        jwt: Jwt?,
        tenantId: Long,
        brokerPolicy: AgentBrokerPolicy?,
        toolPepPolicy: ToolPepPolicy? = null
    ): Boolean {
        if (brokerPolicy != null) {
            return true
        }
        if (toolPepPolicy?.allowPdpDelegatedCheck == true) {
            return true
        }
        val callerMemUuid = jwt?.claims?.get("membership_uuid")?.toString()?.takeIf { it.isNotBlank() }
        if (callerMemUuid != null && callerMemUuid == explicitSubjectUuid) {
            return true
        }
        val callerMemId = jwt?.claims?.get("membership_id")?.toString()?.toLongOrNull()
            ?: jwt?.claims?.get("user_id")?.toString()?.toLongOrNull()
        val hasUserIdClaim = jwt?.claims?.get("user_id") != null
        if (hasUserIdClaim && callerMemId != null &&
            toolAuthzRepository.resolveMembershipIdByUuid(tenantId, explicitSubjectUuid) == callerMemId
        ) {
            return true
        }
        return false
    }

    private fun resolveTargetSubject(
        tenantId: Long,
        req: ProgrammaticDecisionReq,
        jwt: Jwt?,
        agent: AgentIdentityEntity?,
        target: OutboundPdpTarget?
    ): ResolvedSubject {
        val explicitUuid = resolveSubjectMembershipUuid(req, jwt)
        if (explicitUuid != null) {
            val id = toolAuthzRepository.resolveMembershipIdByUuid(tenantId, explicitUuid)
                ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "主体员工不存在: $explicitUuid")
            return ResolvedSubject(membershipId = id, membershipUuid = explicitUuid, isHumanDelegated = true, membershipUuidVerified = true)
        }
        val jwtMemId = jwt?.claims?.get("membership_id")?.toString()?.toLongOrNull()
            ?: jwt?.claims?.get("user_id")?.toString()?.toLongOrNull()
        val jwtMemUuid = jwt?.claims?.get("membership_uuid")?.toString()?.takeIf { it.isNotBlank() }
        if (jwtMemId != null && jwt?.claims?.get("user_id") != null) {
            // membership_uuid claim 在场才算可核验 membership uuid；回落 jwt.sub 不是
            return ResolvedSubject(
                membershipId = jwtMemId,
                membershipUuid = jwtMemUuid ?: jwt.subject,
                isHumanDelegated = true,
                membershipUuidVerified = jwtMemUuid != null
            )
        }
        // 出站入口预置的目标成员（M2M / 委托态 JWT 常无 user_id claim）；带 act 即受委托
        if (target?.membershipId != null) {
            return ResolvedSubject(
                membershipId = target.membershipId,
                membershipUuid = target.membershipUuid,
                isHumanDelegated = jwt?.claims?.get("act") != null,
                membershipUuidVerified = target.membershipUuid != null
            )
        }
        val agentMemId = agent?.let(agentIdentityRepository::resolveAgentMembershipId)
        return ResolvedSubject(membershipId = agentMemId, membershipUuid = agent?.uuid, isHumanDelegated = false)
    }

    /**
     * 调用方应用记录解析（`client_id` claim，`azp` 回落；查询失败按无应用处理）。
     * broker policy 与 tool_pep_policy 同源共用一次查询（Task 9 复审 carried-pointer 3）。
     */
    private fun resolveCallerClientApplication(jwt: Jwt?): AgentIdentityRepository.BrokerApplicationRecord? {
        val clientId = jwt?.claims?.get("client_id")?.toString()?.takeIf { it.isNotBlank() }
            ?: jwt?.claims?.get("azp")?.toString()?.takeIf { it.isNotBlank() }
            ?: return null
        return runCatching { agentIdentityRepository.findBrokerApplicationByClientId(clientId) }.getOrNull()
    }

    private fun parseClientMetadata(app: AgentIdentityRepository.BrokerApplicationRecord?): Map<String, Any?>? =
        app?.customClientMetadata
            ?.takeIf { it.isNotBlank() }
            ?.let { raw -> runCatching { JacksonUtils.parseMap(raw) }.getOrNull() }

    private fun brokerPolicyOf(app: AgentIdentityRepository.BrokerApplicationRecord?): AgentBrokerPolicy? =
        AgentBrokerPolicy.fromMetadata(parseClientMetadata(app))

    private fun toolPepPolicyOf(app: AgentIdentityRepository.BrokerApplicationRecord?): ToolPepPolicy? =
        ToolPepPolicy.fromMetadata(parseClientMetadata(app))

    private fun resolveCallerBrokerPolicy(jwt: Jwt?): AgentBrokerPolicy? =
        brokerPolicyOf(resolveCallerClientApplication(jwt))

    private fun persist(
        decisionId: String,
        req: ProgrammaticDecisionReq,
        agentUuid: String?,
        subjectUuid: String?,
        resp: ProgrammaticDecisionResp
    ): ProgrammaticDecisionResp {
        runCatching {
            val auditSvc = auditLogServiceProvider?.ifAvailable ?: return@runCatching
            val subject = runCatching { auditSubjectResolverProvider?.ifAvailable?.resolve() }.getOrNull()
            val argsHash = runCatching { approvalServiceProvider?.ifAvailable?.canonicalSha256(req.actionArgs) }.getOrNull()
            auditSvc.saveAsync(
                AuditLogEntity(
                    tenantCode = runCatching { RequestContext.getTenantCode() }.getOrNull(),
                    auditType = AuditTypeEnum.ACCESS.code,
                    action = "PROGRAMMATIC_PDP_DECISION",
                    module = "agent-pdp",
                    description = "统一策略决策: ${resp.decision} (${req.tool.name})",
                    userId = subject?.actorMembershipId,
                    username = subject?.actorName ?: subjectUuid,
                    realName = subject?.actorName,
                    subjectType = subject?.subjectType,
                    onBehalfOfId = subject?.onBehalfOfId,
                    onBehalfOfName = subject?.onBehalfOfName ?: subjectUuid,
                    // M2M 代查链优先：PEP 透传的 caller_act_chain 优先于主体自身 act 链
                    actChain = req.context?.callerActChain?.trim()?.takeIf { it.isNotBlank() }
                        ?: subject?.actChainJson,
                    targetType = req.resource?.type ?: "agent_tool",
                    targetName = req.tool.name,
                    requestUrl = "/v1/authz/decisions",
                    requestMethod = "POST",
                    requestBody = listOfNotNull(
                        "decision_id=$decisionId",
                        agentUuid?.let { "agent=$it" },
                        req.context?.bizRef?.let { "biz_ref=$it" },
                        req.context?.entryChannel?.let { "channel=$it" },
                        req.context?.callerClientId?.let { "caller=$it" },
                        argsHash?.let { "args_hash=$it" },
                        req.context?.callerApiKeyUuid?.trim()
                            ?.takeIf { it.isNotBlank() }?.let { "caller_api_key=$it" }
                    ).joinToString(";"),
                    result = if (resp.allowed) AuditResultEnum.SUCCESS.code else AuditResultEnum.FAILURE.code,
                    errorMessage = resp.reasonCode
                )
            )
        }.onFailure {
            logger.debug("Programmatic PDP 审计落库失败 decision_id={} err={}", decisionId, it.message)
        }
        runCatching {
            anomalyDetectorProvider?.ifAvailable?.recordDecisionOutcome(
                RequestContext.getTenantId(), agentUuid, resp.decision, resp.reasonCode
            )
        }
        return resp
    }
}

/** [ProgrammaticDecisionService.decideForOutbound] 的入参：调用方按自身既有逻辑解析好的目标成员。 */
internal data class OutboundPdpTarget(
    val membershipId: Long?,
    val membershipUuid: String?,
    /** 出站提供方；审批单落库的 provider_code 取它，缺省回落显式 ALLOW 规则上的提供方 */
    val providerCode: String? = null
)

/** [ProgrammaticDecisionService.decideForOutbound] 的出参：裁决 + 出站取票仍需要的 Agent 与显式 ALLOW 规则上的出站提供方。 */
internal data class OutboundPdpOutcome(
    val resp: ProgrammaticDecisionResp,
    val agent: AgentIdentityEntity?,
    val allowRuleProviderCode: String?
)

private data class PdpEvaluation(
    val resp: ProgrammaticDecisionResp,
    val agentUuid: String?,
    val subjectUuid: String?,
    val agent: AgentIdentityEntity?,
    val allowRuleProviderCode: String?
)
