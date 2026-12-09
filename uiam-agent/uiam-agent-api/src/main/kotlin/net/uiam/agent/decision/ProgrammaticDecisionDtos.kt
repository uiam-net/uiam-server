package net.uiam.agent.decision

import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank

/**
 * Programmatic PDP 工具描述（Batch 2B）。
 *
 * 支持已注册进 `agent_tools` 的工具与外部编排平台（如外部编排平台）动态发布的工具：
 * - [category]：`builtin_shell` / `script` / `connector` / `ext_mcp` / `plugin` / `rag` / `workflow`
 * - [riskLevel]：`read` / `write` / `destructive` / `external_egress`
 */
data class ProgrammaticToolDescriptor(
    @field:NotBlank(message = "tool.name 不能为空")
    val name: String = "",
    val uuid: String? = null,
    val category: String? = null,
    val riskLevel: String? = null,
    val targetHost: String? = null
)

/**
 * Programmatic PDP 目标资源描述（UUID-only）。
 */
data class ProgrammaticResourceDescriptor(
    val type: String? = null,
    val uuid: String? = null,
    val classification: String? = null,
    val attributes: Map<String, Any?>? = null
)

/**
 * Programmatic PDP 调用上下文（含外部调用方渠道与交互模式，支撑 Agent-as-a-Tool / Codex）。
 */
data class ProgrammaticDecisionContext(
    val bizRef: String? = null,
    val callId: String? = null,
    val sessionUuid: String? = null,
    val delegationMode: String? = null,
    /** 调用入口渠道：web / mcp_external / api_s2s / schedule */
    val entryChannel: String? = null,
    /** 上游调用方客户端（如各类业务后端） */
    val callerClientId: String? = null,
    /** 客户端信任等级：FIRST_PARTY_WEB / VERIFIED_S2S / EXTERNAL_MCP_CLIENT / UNTRUSTED_DCR */
    val clientTrustLevel: String? = null,
    /** 交互模式：interactive / async_callback / non_interactive */
    val interactionMode: String? = null,
    /** 调用方 JWT jti（PEP 透传；审计链路消费） */
    val callerJti: String? = null,
    /** 调用方 act 委托链（PEP 透传；审计侧消费） */
    val callerActChain: String? = null,
    /** 调用方 API Key uuid（PEP 透传；API Key 调用方标识） */
    val callerApiKeyUuid: String? = null
)

/**
 * Programmatic PDP 请求体（POST /v1/authz/decisions，snake_case wire，UUID-only）。
 */
data class ProgrammaticDecisionReq(
    val agentUuid: String? = null,
    val subjectMembershipUuid: String? = null,
    val action: String? = null,
    @field:Valid
    val tool: ProgrammaticToolDescriptor = ProgrammaticToolDescriptor(),
    val actionArgs: Map<String, Any?>? = null,
    val resource: ProgrammaticResourceDescriptor? = null,
    val context: ProgrammaticDecisionContext? = null,
    val mandateToken: String? = null
)

/**
 * 机器可执行补救指引（5 态 Remediation Protocol）。
 */
data class ProgrammaticRemediation(
    val type: String,
    val approvalId: String? = null,
    val approvalUrl: String? = null,
    val approverRouting: String? = null,
    val sodEnforced: Boolean? = null,
    val argsSha256: String? = null,
    val consentUrl: String? = null,
    val providerCode: String? = null,
    val retryAfterSeconds: Long? = null
)

/**
 * Programmatic PDP 响应体（HTTP 200 始终返回结构化 5 态裁决，UUID-only）。
 */
data class ProgrammaticDecisionResp(
    val decisionId: String,
    val allowed: Boolean,
    val decision: String,
    val reasonCode: String? = null,
    val reasonMessage: String? = null,
    val effectiveAutonomyLevel: String? = null,
    val obligations: Map<String, Any?>? = null,
    val remediation: ProgrammaticRemediation? = null,
    val evaluatedLayers: List<String> = emptyList()
)
