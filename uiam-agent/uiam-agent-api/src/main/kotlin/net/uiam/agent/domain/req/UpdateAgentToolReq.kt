package net.uiam.agent.domain.req

import jakarta.validation.constraints.Size

/**
 * 更新 MCP 工具请求（字段全部可选）
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
data class UpdateAgentToolReq(
    @field:Size(max = 100, message = "工具名长度不能超过100个字符")
    val name: String? = null,

    @field:Size(max = 200, message = "展示名长度不能超过200个字符")
    val displayName: String? = null,

    val description: String? = null,

    val inputSchema: String? = null,

    val handlerType: String? = null,

    val handlerConfig: String? = null,

    @field:Size(max = 100, message = "权限代码长度不能超过100个字符")
    val requiredPermission: String? = null,

    val status: Int? = null,

    /** 空间 uuid */
    val spaceId: String? = null
)
