package net.uiam.agent.domain.entity

import java.time.OffsetDateTime

/**
 * MCP 工具实体
 *
 * 映射 agent_tools 表，记录租户/空间下注册的 MCP 工具及其所需权限。
 *
 * 字段说明：
 * - [requiredPermission]: 调用工具所需的 permission code（如 `tool:weather:execute`），
 *   调用方必须在 SecurityContext 中持有 `PERM_{requiredPermission}` 才能执行。
 * - [handlerType]: 执行器类型，INTERNAL_BEAN / HTTP_WEBHOOK / DISABLED。
 * - [status]: 1=启用, 0=禁用。
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
data class AgentToolEntity(
    var id: Long? = null,

    /** 公开 ID（UUIDv7） */
    var uuid: String? = null,

    /** 租户 ID（0 = 系统内置工具，全局共享） */
    var tenantId: Long? = null,

    /** 空间 ID（null = 租户级工具） */
    var spaceId: Long? = null,

    /** 工具名（MCP tool name，租户内唯一） */
    var name: String? = null,

    /** 展示名（给人类看） */
    var displayName: String? = null,

    /** 工具描述（给 LLM 看，说明工具用途） */
    var description: String? = null,

    /** JSON Schema（MCP input_schema，定义工具参数） */
    var inputSchema: String? = null,

    /** 执行器类型（INTERNAL_BEAN/HTTP_WEBHOOK/DISABLED） */
    var handlerType: String? = "INTERNAL_BEAN",

    /** JSON（执行器配置） */
    var handlerConfig: String? = null,

    /** 调用所需的 permission code */
    var requiredPermission: String? = null,

    /** 状态：1=启用, 0=禁用 */
    var status: Int? = 1,

    var createdBy: Long? = null,

    var updatedBy: Long? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null,

    /** 更新时间 */
    var updatedAt: OffsetDateTime? = null,

    /** 删除时间（软删除，null = 未删除） */
    var deletedAt: OffsetDateTime? = null
) {
    /**
     * 是否启用
     */
    fun isEnabled(): Boolean = status == 1 && deletedAt == null

    /**
     * 是否已删除
     */
    fun isDeleted(): Boolean = deletedAt != null
}
