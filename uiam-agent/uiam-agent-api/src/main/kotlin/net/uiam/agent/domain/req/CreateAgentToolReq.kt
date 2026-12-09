package net.uiam.agent.domain.req

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 创建 MCP 工具请求
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
data class CreateAgentToolReq(
    /**
     * 工具名（MCP tool name，租户内唯一）
     */
    @field:NotBlank(message = "工具名不能为空")
    @field:Size(max = 100, message = "工具名长度不能超过100个字符")
    val name: String,

    /**
     * 展示名（给人类看）
     */
    @field:Size(max = 200, message = "展示名长度不能超过200个字符")
    val displayName: String? = null,

    /**
     * 工具描述（给 LLM 看）
     */
    val description: String? = null,

    /**
     * JSON Schema（MCP input_schema）
     */
    val inputSchema: String? = null,

    /**
     * 执行器类型，默认 INTERNAL_BEAN
     */
    val handlerType: String = "INTERNAL_BEAN",

    /**
     * 执行器配置（JSON）
     */
    val handlerConfig: String? = null,

    /**
     * 调用所需的 permission code
     */
    @field:Size(max = 100, message = "权限代码长度不能超过100个字符")
    val requiredPermission: String? = null,

    /**
     * 空间 uuid（null = 租户级工具）
     */
    val spaceId: String? = null
)
