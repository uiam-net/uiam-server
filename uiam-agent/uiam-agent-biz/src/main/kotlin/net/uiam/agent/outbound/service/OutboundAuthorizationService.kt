package net.uiam.agent.outbound.service

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.stereotype.Service
import net.uiam.agent.decision.OutboundPdpTarget
import net.uiam.agent.decision.ProgrammaticDecisionContext
import net.uiam.agent.decision.ProgrammaticDecisionReq
import net.uiam.agent.decision.ProgrammaticDecisionService
import net.uiam.agent.decision.ProgrammaticResourceDescriptor
import net.uiam.agent.decision.ProgrammaticToolDescriptor
import net.uiam.agent.immunity.AgentAnomalyDetector
import net.uiam.agent.outbound.domain.req.OutboundAuthorizeReq
import net.uiam.agent.outbound.domain.resp.OutboundAuthorizeResp
import net.uiam.agent.outbound.domain.resp.OutboundConsentPayload
import net.uiam.agent.outbound.repository.OutboundProviderRepository
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.service.ToolExecutionService
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditResultEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.AuditSubjectResolver
import net.uiam.audit.service.IAuditLogService
import net.uiam.authn.domain.model.AgentBrokerPolicy
import net.uiam.authn.domain.model.ToolPepPolicy
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.util.UUID

/**
 * 2B 统一出站决策与 Broker 受控取票服务（对齐 ADR-3 / ADR-5）。
 *
 * 第 1 层裁决委托 [ProgrammaticDecisionService.decideForOutbound]（与 POST /v1/authz/decisions 同一内核）；
 * 本类只负责目标员工解析、响应形状映射与第 2 层 Token Vault 取票。
 */
@Service
open class OutboundAuthorizationService(
    private val toolAuthzRepository: OutboundToolAuthzRepository,
    private val providerRepository: OutboundProviderRepository,
    private val agentIdentityRepository: AgentIdentityRepository,
    private val vaultService: OutboundTokenVaultService,
    private val decisionService: ProgrammaticDecisionService,
    private val auditLogServiceProvider: ObjectProvider<IAuditLogService>? = null,
    private val auditSubjectResolverProvider: ObjectProvider<AuditSubjectResolver>? = null,
    private val anomalyDetectorProvider: ObjectProvider<AgentAnomalyDetector>? = null
) {
    private val logger = LoggerFactory.getLogger(OutboundAuthorizationService::class.java)

    open fun authorize(req: OutboundAuthorizeReq): OutboundAuthorizeResp {
        val decisionId = UUID.randomUUID().toString()
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")
        val auth = SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken
        val jwt = auth?.token
        val isM2mCaller = jwt == null || jwt.claims["act"] == null

        // 1. 解析目标员工 membershipId（M2M 代查绝不继承 M2M 自身权限）
        val targetMembershipUuid = req.subjectMembershipUuid?.takeIf { it.isNotBlank() }
            ?: jwt?.claims?.get("membership_uuid")?.toString()
        val targetMembershipId: Long = when {
            !req.subjectMembershipUuid.isNullOrBlank() ->
                toolAuthzRepository.resolveMembershipIdByUuid(tenantId, req.subjectMembershipUuid!!)
                    ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "员工不存在: ${req.subjectMembershipUuid}")
            else -> jwt?.claims?.get("membership_id")?.toString()?.toLongOrNull()
                ?: jwt?.claims?.get("user_id")?.toString()?.toLongOrNull()
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "缺少 subject_membership_uuid")
        }
        val agentUuid = req.agentUuid?.takeIf { it.isNotBlank() } ?: jwt?.claims?.get("agent_id")?.toString()

        // 2. 第 1 层：统一分层 PDP（Agent 生命周期 / Boundary / 自主度 / 显式规则 / RBAC / ABAC / 预算 / HITL）。
        //    委托 ProgrammaticDecisionService；目标成员由上面解析后预置（JWT 可无 user_id claim）。
        val pdpReq = ProgrammaticDecisionReq(
            agentUuid = agentUuid,
            subjectMembershipUuid = req.subjectMembershipUuid?.takeIf { it.isNotBlank() },
            tool = ProgrammaticToolDescriptor(name = req.toolName, category = req.toolCategory, riskLevel = req.toolRiskLevel),
            actionArgs = req.actionArgs,
            resource = ProgrammaticResourceDescriptor(
                type = "mcp_tool",
                uuid = req.toolName,
                attributes = mapOf("tool_name" to req.toolName)
            ),
            context = (req.context ?: ProgrammaticDecisionContext())
                .let { if (it.bizRef == null && req.bizRef != null) it.copy(bizRef = req.bizRef) else it },
            mandateToken = req.mandateToken
        )
        val outcome = decisionService.decideForOutbound(pdpReq, OutboundPdpTarget(targetMembershipId, targetMembershipUuid, req.providerCode?.takeIf { it.isNotBlank() }))
        val pdp = outcome.resp
        val agent = outcome.agent
        val obligations = pdp.obligations
        val allowRuleProviderCode = outcome.allowRuleProviderCode

        if (pdp.decision != "ALLOW") {
            val remediation = pdp.remediation?.copy(
                providerCode = req.providerCode?.takeIf { it.isNotBlank() } ?: allowRuleProviderCode
            )
            // 兼容既有客户端：审批单信息同时保留在 obligations.approval_id / approval_url
            val mergedObligations = buildMap<String, Any?> {
                obligations?.let { putAll(it) }
                remediation?.approvalId?.let {
                    put("approval_id", it)
                    remediation.approvalUrl?.let { url -> put("approval_url", url) }
                }
            }.takeIf { it.isNotEmpty() }
            return finish(
                decisionId, req, targetMembershipUuid, agentUuid,
                OutboundAuthorizeResp(
                    decision = pdp.decision,
                    decisionId = decisionId,
                    reason = pdp.reasonCode,
                    obligations = mergedObligations,
                    toolName = req.toolName,
                    providerCode = req.providerCode,
                    remediation = remediation
                )
            )
        }

        // 3. 第 2 层：Token Vault 取票（含 Broker 明文隔离）
        val effectiveProviderCode = req.providerCode?.takeIf { it.isNotBlank() } ?: allowRuleProviderCode
        if (effectiveProviderCode.isNullOrBlank()) {
            return finish(
                decisionId, req, targetMembershipUuid, agentUuid,
                OutboundAuthorizeResp(
                    decision = "ALLOW",
                    decisionId = decisionId,
                    obligations = obligations,
                    toolName = req.toolName,
                    providerCode = null
                )
            )
        }

        val provider = providerRepository.findByCode(tenantId, effectiveProviderCode.trim().lowercase())
            ?: throwError(ErrorCodeEnum.AGENT_OUTBOUND_PROVIDER_NOT_FOUND, "Provider 不存在: $effectiveProviderCode")
        if (provider.status != 1) {
            return finish(
                decisionId, req, targetMembershipUuid, agentUuid,
                OutboundAuthorizeResp(
                    decision = "DENY",
                    decisionId = decisionId,
                    reason = "PROVIDER_DISABLED",
                    toolName = req.toolName,
                    providerCode = provider.code
                )
            )
        }

        val requiredScopes = req.requiredScopes ?: emptyList()
        val actClaim = jwt?.claims?.get("act") as? Map<*, *>
        val isBrokerCaller = isOutboundBrokerCaller(auth, jwt, isM2mCaller)

        return when (val acquired = vaultService.acquireCredential(
            tenantId = tenantId,
            provider = provider,
            membershipId = targetMembershipId,
            membershipUuid = targetMembershipUuid,
            agentId = agent?.id,
            agentUuid = agent?.uuid,
            requiredScopes = requiredScopes,
            redirectUri = req.redirectUri,
            actClaim = actClaim
        )) {
            is VaultAcquireResult.ConsentRequired -> finish(
                decisionId, req, targetMembershipUuid, agentUuid,
                OutboundAuthorizeResp(
                    decision = "CONSENT_REQUIRED",
                    decisionId = decisionId,
                    reason = "GRANT_MISSING_OR_EXPIRED",
                    obligations = obligations,
                    toolName = req.toolName,
                    providerCode = provider.code,
                    consent = OutboundConsentPayload(
                        authorizeUrl = acquired.authorizeUrl,
                        providerCode = acquired.providerCode,
                        requiredScopes = acquired.requiredScopes,
                        expiresIn = acquired.expiresIn
                    )
                )
            )
            is VaultAcquireResult.Acquired -> finish(
                decisionId, req, targetMembershipUuid, agentUuid,
                OutboundAuthorizeResp(
                    decision = "ALLOW",
                    decisionId = decisionId,
                    obligations = obligations,
                    toolName = req.toolName,
                    providerCode = provider.code,
                    // ADR-5 Broker 明文隔离红线：非 Broker 调用方不返明文 access_token
                    credential = if (isBrokerCaller) acquired.payload else null
                )
            )
        }
    }

    private fun isOutboundBrokerCaller(
        auth: JwtAuthenticationToken?,
        jwt: Jwt?,
        isM2mCaller: Boolean
    ): Boolean {
        val authorities = auth?.authorities?.mapNotNull { it.authority } ?: emptyList()
        if ("PERM_tenant:agent:outbound:broker" in authorities ||
            "ROLE_tenant_admin" in authorities ||
            "ROLE_system_admin" in authorities
        ) {
            return true
        }
        val brokerClaim = jwt?.claims?.get("outbound_token_broker")?.toString()?.toBooleanStrictOrNull() == true
        if (brokerClaim && isM2mCaller) return true
        // Batch 2A/2B：已配置 agent_broker_policy.enabled=true 的受信任平台 Broker 自动具备出站代取资格；
        // UTIS v1（Task 11，规格 §5.1.2）：outbound_gateway sidecar 的 tool_pep_policy.allow_outbound_token_broker=true
        // 仅放行此处出站取票，不做任何 /v1/broker/agents 或 RFC 8693 Broker 能力放行
        val clientId = jwt?.claims?.get("client_id")?.toString()?.takeIf { it.isNotBlank() }
            ?: jwt?.claims?.get("azp")?.toString()?.takeIf { it.isNotBlank() }
        if (clientId != null && isM2mCaller) {
            val app = runCatching { agentIdentityRepository.findBrokerApplicationByClientId(clientId) }.getOrNull()
            val metadata = app?.customClientMetadata?.takeIf { it.isNotBlank() }?.let { raw ->
                runCatching { tech.zhenbei.unilibs.common.util.json.JacksonUtils.parseMap(raw) }.getOrNull()
            }
            if (AgentBrokerPolicy.fromMetadata(metadata)?.enabled == true) {
                return true
            }
            if (ToolPepPolicy.fromMetadata(metadata)?.allowOutboundTokenBroker == true) {
                return true
            }
        }
        return false
    }

    private fun finish(
        decisionId: String,
        req: OutboundAuthorizeReq,
        subjectUuid: String?,
        agentUuid: String?,
        resp: OutboundAuthorizeResp
    ): OutboundAuthorizeResp {
        runCatching {
            val auditSvc = auditLogServiceProvider?.ifAvailable ?: return@runCatching
            val subject = runCatching { auditSubjectResolverProvider?.ifAvailable?.resolve() }.getOrNull()
            @Suppress("UNCHECKED_CAST")
            val digest = ToolExecutionService.argumentsDigest(req.actionArgs as? Map<String, Any>)
            auditSvc.saveAsync(
                AuditLogEntity(
                    tenantCode = runCatching { RequestContext.getTenantCode() }.getOrNull(),
                    auditType = AuditTypeEnum.ACCESS.code,
                    action = "AGENT_OUTBOUND_AUTHORIZE",
                    module = "agent-outbound",
                    description = "出站工具授权: ${resp.decision} (${req.toolName})",
                    userId = subject?.actorMembershipId,
                    username = subject?.actorName ?: subjectUuid,
                    realName = subject?.actorName,
                    subjectType = subject?.subjectType,
                    onBehalfOfId = subject?.onBehalfOfId,
                    onBehalfOfName = subject?.onBehalfOfName ?: subjectUuid,
                    actChain = subject?.actChainJson,
                    targetType = "outbound_tool",
                    targetName = req.toolName,
                    requestUrl = "/v1/agents/outbound/authorize",
                    requestMethod = "POST",
                    requestBody = listOfNotNull(
                        "decision_id=$decisionId",
                        agentUuid?.let { "agent=$it" },
                        req.bizRef?.let { "biz_ref=$it" },
                        digest?.let { "args_hash=$it" }
                    ).joinToString(";"),
                    result = if (resp.decision == "ALLOW") AuditResultEnum.SUCCESS.code else AuditResultEnum.FAILURE.code,
                    errorMessage = resp.reason
                )
            )
        }.onFailure {
            logger.debug("出站决策审计落库失败 decision_id={} err={}", decisionId, it.message)
        }
        runCatching {
            anomalyDetectorProvider?.ifAvailable?.recordDecisionOutcome(
                RequestContext.getTenantId(), agentUuid, resp.decision, resp.reason
            )
        }
        return resp
    }
}
