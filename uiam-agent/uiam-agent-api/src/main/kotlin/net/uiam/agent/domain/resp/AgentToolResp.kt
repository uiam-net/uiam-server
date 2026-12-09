package net.uiam.agent.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty

/**
 * MCP 工具响应 DTO
 *
 * 对外暴露的工具信息（id 为 uuid 字符串）。
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
data class AgentToolResp(
    @field:JsonProperty("id")
    val id: String? = null,

    @field:JsonIgnore
    val internalId: Long? = null,

    val name: String? = null,

    val displayName: String? = null,

    val description: String? = null,

    val inputSchema: String? = null,

    val handlerType: String? = null,

    val requiredPermission: String? = null,

    val status: Int? = null
)
