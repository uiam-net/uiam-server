package net.uiam.agent.service

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.stereotype.Service
import net.uiam.agent.approval.service.AgentActionApprovalService
import net.uiam.agent.domain.entity.AgentToolEntity
import net.uiam.agent.immunity.AgentRiskImmunityService
import net.uiam.agent.security.McpAccessGuard
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditResultEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.AuditSubjectResolver
import net.uiam.audit.service.IAuditLogService
import net.uiam.authz.domain.enums.RemediationTypeEnum
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.service.IPolicyDecisionService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.AuthorizationException
import net.uiam.core.exception.throwError
import java.security.MessageDigest

/**
 * MCP 工具执行服务
 *
 * 委托 [ToolAuthorizationService] 完成工具解析与授权判定（租户内解析 + 状态校验 +
 * required_permission 校验），本服务负责分发到对应 handler。
 *
 * P4 阶段仅实现 INTERNAL_BEAN 的占位返回；HTTP_WEBHOOK 因 SSRF 风险延后。
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
@Service
class ToolExecutionService(
    private val toolAuthorizationService: ToolAuthorizationService,
    private val auditLogService: IAuditLogService,
    private val subjectResolver: AuditSubjectResolver,
    private val policyDecisionServiceProvider: ObjectProvider<IPolicyDecisionService>? = null,
    private val mcpAccessGuardProvider: ObjectProvider<McpAccessGuard>? = null,
    private val agentServiceProvider: ObjectProvider<IAgentService>? = null,
    private val approvalServiceProvider: ObjectProvider<AgentActionApprovalService>? = null,
    private val riskImmunityServiceProvider: ObjectProvider<AgentRiskImmunityService>? = null
) {

    private val logger = LoggerFactory.getLogger(ToolExecutionService::class.java)

    companion object {
        const val HANDLER_INTERNAL_BEAN = "INTERNAL_BEAN"
        const val HANDLER_HTTP_WEBHOOK = "HTTP_WEBHOOK"
        const val HANDLER_DISABLED = "DISABLED"

        /**
         * 参数摘要（spec K.1.2）：排序键规范化后 SHA-256，与键序无关；
         * 只落摘要不落明文（K.3.1 敏感载荷铁律）。null 参数 → null。
         */
        internal fun argumentsDigest(arguments: Map<String, Any>?): String? {
            if (arguments == null) return null
            val canonical = arguments.toSortedMap().toString()
            return MessageDigest.getInstance("SHA-256")
                .digest(canonical.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
        }

        internal fun buildToolCallAudit(
            name: String,
            arguments: Map<String, Any>?,
            result: String,
            errorMessage: String?,
            durationMs: Long,
            subject: AuditSubjectResolver.ResolvedAuditSubject?
        ): AuditLogEntity = AuditLogEntity(
            tenantCode = runCatching { RequestContext.getTenantCode() }.getOrNull(),
            auditType = AuditTypeEnum.DATA.code,
            action = "TOOL_CALL",
            module = "mcp",
            description = "MCP 工具调用: $name",
            userId = subject?.actorMembershipId,
            username = subject?.actorName,
            realName = subject?.actorName,
            subjectType = subject?.subjectType,
            onBehalfOfId = subject?.onBehalfOfId,
            onBehalfOfName = subject?.onBehalfOfName,
            actChain = subject?.actChainJson,
            targetType = "mcp_tool",
            targetName = name,
            requestUrl = "/mcp",
            requestMethod = "POST",
            requestBody = argumentsDigest(arguments),
            result = result,
            errorMessage = errorMessage,
            duration = durationMs
        )
    }

    /**
     * 执行指定工具，返回符合 MCP 规范的结果结构。
     *
     * @param name 工具名（租户内唯一）
     * @param arguments 调用参数（来自 JSON-RPC params.arguments）
     */
    fun executeTool(name: String, arguments: Map<String, Any>?): Map<String, Any> {
        val start = System.currentTimeMillis()
        try {
            val result = doExecute(name, arguments)
            auditToolCall(name, arguments, AuditResultEnum.SUCCESS.code, null, System.currentTimeMillis() - start)
            return result
        } catch (e: Exception) {
            auditToolCall(name, arguments, AuditResultEnum.FAILURE.code, e.message, System.currentTimeMillis() - start)
            throw e
        }
    }

    /** 原 executeTool 方法体原样搬入（权限校验 / handler 分发 / 异常抛出逻辑一律不动）。 */
    @Suppress("UNCHECKED_CAST")
    private fun doExecute(name: String, arguments: Map<String, Any>?): Map<String, Any> {
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")

        // 授权判定与决策端点共享同一语义；判定服务本身不读 SecurityContext，
        // authorities 由本服务从当前认证主体取出后传入
        val authorities: Collection<GrantedAuthority> =
            SecurityContextHolder.getContext().authentication?.authorities ?: emptyList()
        val tool = when (val result = toolAuthorizationService.evaluate(tenantId, name, authorities)) {
            is ToolAuthorization.Allowed -> result.tool
            is ToolAuthorization.Denied -> when (result.reason) {
                ToolAuthorizationService.REASON_TOOL_NOT_FOUND ->
                    throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, result.message)
                ToolAuthorizationService.REASON_TOOL_DISABLED ->
                    throwError(ErrorCodeEnum.BUSINESS_ERROR, result.message)
                else -> throw AuthorizationException(message = result.message)
            }
        }

        // 统一分层 PDP 叠加校验（ADR-3：内置 /mcp 同样受 Boundary / ABAC / L0-L1 自主度 / 行为预算护栏约束）
        val pdp = runCatching { policyDecisionServiceProvider?.ifAvailable }.getOrNull()
        val jwtAuth = SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken
        if (pdp != null && jwtAuth != null) {
            val jwt = jwtAuth.token
            val guard = runCatching { mcpAccessGuardProvider?.ifAvailable }.getOrNull()
            val membershipId = jwt.claims["membership_id"]?.toString()?.toLongOrNull()
                ?: jwt.claims["user_id"]?.toString()?.toLongOrNull() ?: 0L
            val actionCode = tool.requiredPermission?.takeIf { it.isNotBlank() } ?: name
            val pdpDecision = pdp.decide(
                AuthorizationRequest(
                    tenantId = tenantId,
                    spaceId = runCatching { RequestContext.getSpaceId() }.getOrNull(),
                    subject = SubjectDescriptor(userId = membershipId),
                    action = actionCode,
                    resource = ResourceDescriptor(type = "mcp_tool", uuid = name, attributes = mapOf("tool_name" to name)),
                    agent = guard?.buildAgentPdpContext(jwt, name) ?: emptyMap(),
                    actionArgs = arguments ?: emptyMap(),
                    explicitAuthorities = authorities.mapNotNull { it.authority }
                )
            )
            if (pdpDecision.remediation != RemediationTypeEnum.ALLOW) {
                throw AuthorizationException(message = pdpDecision.reason ?: "统一 PDP 拒绝工具执行: ${pdpDecision.remediation}")
            }
        }

        logger.info(
            "执行 MCP 工具: tenantId={}, name={}, handlerType={}, args={}",
            tenantId, name, tool.handlerType, arguments?.keys
        )

        return when (tool.handlerType?.uppercase()) {
            HANDLER_INTERNAL_BEAN -> executeInternalBean(tool, arguments)
            HANDLER_HTTP_WEBHOOK -> executeHttpWebhook(tool, arguments)
            HANDLER_DISABLED -> {
                throwError(ErrorCodeEnum.BUSINESS_ERROR, "工具已被禁用 (handler_type=DISABLED): $name")
            }
            else -> {
                logger.warn("未知的 handler_type: {}, tool={}", tool.handlerType, name)
                throwError(ErrorCodeEnum.BUSINESS_ERROR, "未知的工具执行器类型: ${tool.handlerType}")
            }
        }
    }

    /** 审计失败不阻塞业务主流程（对齐 WebhookServiceImpl 的事件分发容错风格）。 */
    private fun auditToolCall(
        name: String,
        arguments: Map<String, Any>?,
        result: String,
        errorMessage: String?,
        durationMs: Long
    ) {
        try {
            val subject = runCatching { subjectResolver.resolve() }.getOrNull()
            auditLogService.saveAsync(
                buildToolCallAudit(name, arguments, result, errorMessage, durationMs, subject)
            )
        } catch (e: Exception) {
            logger.warn("tools/call 审计落库失败 tool={} err={}", name, e.message)
        }
    }

    /**
     * INTERNAL_BEAN 执行器（ADR-7 收敛为 UIAM 自身管理面治理工具入口）：
     * - `uiam.list_agents`：分页列出租户数字员工
     * - `uiam.get_agent`：查询单个数字员工详情
     * - `uiam.suspend_agent`：一键熔断暂停数字员工
     * - `uiam.list_pending_approvals`：查看租户待处理 HITL 动作审批
     * - `uiam.get_least_privilege_recommendations`：获取数字员工最小权限收敛建议
     */
    private fun executeInternalBean(
        tool: AgentToolEntity,
        arguments: Map<String, Any>?
    ): Map<String, Any> {
        val toolName = tool.name ?: "unknown"
        val args = arguments ?: emptyMap()
        val payload: Any? = when (toolName) {
            "uiam.list_agents" -> {
                val svc = agentServiceProvider?.ifAvailable
                    ?: throwError(ErrorCodeEnum.BUSINESS_ERROR, "Agent 服务未就绪")
                val q = args["q"]?.toString()?.takeIf { it.isNotBlank() }
                val page = (args["page"] as? Number)?.toLong() ?: 1L
                val size = ((args["size"] as? Number)?.toLong() ?: 20L).coerceIn(1L, 100L)
                svc.pageByFilter(filter = null, q = q, sort = null, pageNum = page, pageSize = size)
            }
            "uiam.get_agent" -> {
                val svc = agentServiceProvider?.ifAvailable
                    ?: throwError(ErrorCodeEnum.BUSINESS_ERROR, "Agent 服务未就绪")
                val agentId = args["agent_id"]?.toString()?.takeIf { it.isNotBlank() }
                    ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "缺少参数 agent_id")
                svc.getByUuid(agentId) ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "数字员工不存在: $agentId")
            }
            "uiam.suspend_agent" -> {
                val svc = agentServiceProvider?.ifAvailable
                    ?: throwError(ErrorCodeEnum.BUSINESS_ERROR, "Agent 服务未就绪")
                val agentId = args["agent_id"]?.toString()?.takeIf { it.isNotBlank() }
                    ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "缺少参数 agent_id")
                svc.suspend(agentId)
            }
            "uiam.list_pending_approvals" -> {
                val svc = approvalServiceProvider?.ifAvailable
                    ?: throwError(ErrorCodeEnum.BUSINESS_ERROR, "动作审批服务未就绪")
                val tenantId = RequestContext.requireTenantId()
                val page = (args["page"] as? Number)?.toLong() ?: 1L
                val size = ((args["size"] as? Number)?.toLong() ?: 20L).coerceIn(1L, 100L)
                svc.pageByTenant(tenantId, "PENDING", page, size)
            }
            "uiam.get_least_privilege_recommendations" -> {
                val svc = riskImmunityServiceProvider?.ifAvailable
                    ?: throwError(ErrorCodeEnum.BUSINESS_ERROR, "风险免疫服务未就绪")
                val tenantId = RequestContext.requireTenantId()
                val agentId = args["agent_id"]?.toString()?.takeIf { it.isNotBlank() }
                    ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "缺少参数 agent_id")
                svc.recommendLeastPrivilege(tenantId, agentId)
            }
            else -> mapOf(
                "tool" to toolName,
                "status" to "registered_governance_tool",
                "message" to "UIAM 治理工具 '$toolName' 已通过统一 PDP 校验"
            )
        }
        val text = payload?.let { JacksonUtils.convertJsonStr(it) } ?: payload.toString()
        return mapOf(
            "content" to listOf(
                mapOf(
                    "type" to "text",
                    "text" to text
                )
            ),
            "is_error" to false
        )
    }

    /**
     * HTTP_WEBHOOK 执行器已按 ADR-7 退役：UIAM 内置 /mcp 收敛为自身治理能力入口，
     * 不再代理第三方业务 HTTP 转发；外部工具编排请走 `/v1/agents/outbound/authorize`。
     */
    @Suppress("UNUSED_PARAMETER")
    private fun executeHttpWebhook(
        tool: AgentToolEntity,
        arguments: Map<String, Any>?
    ): Map<String, Any> {
        logger.warn("HTTP_WEBHOOK 业务转发已退役（ADR-7）: tool={}", tool.name)
        throwError(
            ErrorCodeEnum.OPERATION_NOT_ALLOWED,
            "UIAM 已收敛内置 /mcp 边界，不再代理 HTTP_WEBHOOK 业务转发，请改用 /v1/agents/outbound/authorize: ${tool.name}"
        )
    }
}
