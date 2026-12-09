package net.uiam.agent.controller.federation

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.core.repository.TenantRepository

/**
 * 轻量 A2A（Agent-to-Agent）发现名片端点（`/.well-known/agent-card.json`，ADR-6）。
 */
@RestController
@Tag(name = "A2A Agent Card", description = "Agent-to-Agent 只读能力发现名片")
class AgentCardDiscoveryController(
    private val tenantRepository: TenantRepository,
    private val agentIdentityRepository: AgentIdentityRepository
) {
    @GetMapping("/.well-known/agent-card.json")
    @Operation(summary = "获取 UIAM 签名的 A2A 发现名片")
    fun agentCard(
        @RequestParam(name = "tenant_code", required = false) tenantCode: String?,
        @RequestParam(name = "agent_code", required = false) agentCode: String?
    ): Map<String, Any?> {
        if (!tenantCode.isNullOrBlank() && !agentCode.isNullOrBlank()) {
            val tenant = tenantRepository.findTenantByCode(tenantCode.trim())
            val tenantId = tenant?.id
            val agent = if (tenantId != null) agentIdentityRepository.findByAgentCode(tenantId, agentCode.trim()) else null
            if (agent != null) {
                return mapOf(
                    "name" to (agent.displayName ?: agent.agentCode),
                    "description" to (agent.description ?: "UIAM Digital Employee"),
                    "agent_id" to agent.uuid,
                    "agent_code" to agent.agentCode,
                    "autonomy_level" to (agent.autonomyLevel ?: "L1_SUPERVISED"),
                    "lifecycle_status" to agent.lifecycleStatus,
                    "allow_delegation" to agent.allowDelegation,
                    "issued_by" to "uiam",
                    "authentication" to mapOf(
                        "schemes" to listOf("oauth2", "dpop", "rfc8693_delegation", "ephemeral_sub_agent")
                    )
                )
            }
        }
        return mapOf(
            "name" to "UIAM Agent-first Identity Control Plane",
            "version" to "1.0.0",
            "issued_by" to "uiam",
            "capabilities" to mapOf(
                "streaming" to false,
                "delegation" to true,
                "ephemeral_sub_agents" to true,
                "outbound_token_vault" to true
            ),
            "authentication" to mapOf(
                "schemes" to listOf("oauth2", "dpop", "rfc8693_delegation", "ephemeral_sub_agent"),
                "ssf_configuration" to "/.well-known/ssf-configuration"
            )
        )
    }
}
