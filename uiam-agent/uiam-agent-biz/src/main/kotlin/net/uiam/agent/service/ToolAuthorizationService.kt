package net.uiam.agent.service

import org.springframework.security.core.GrantedAuthority
import org.springframework.stereotype.Service
import net.uiam.agent.domain.entity.AgentToolEntity
import net.uiam.agent.repository.AgentToolRepository

/** 工具级授权判定结果（决策端点与工具执行共享同一语义，spec §7）。 */
sealed class ToolAuthorization {
    data class Allowed(val tool: AgentToolEntity) : ToolAuthorization()
    data class Denied(
        val reason: String,           // TOOL_NOT_FOUND / TOOL_DISABLED / PERMISSION_DENIED
        val message: String,          // 沿用 ToolExecutionService 的既有错误文案
        val requiredPermission: String?
    ) : ToolAuthorization()
}

/**
 * 工具级授权：解析工具（租户内）+ 状态校验 + required_permission 校验。
 * 纯判定、无副作用；执行（handler 分发）仍在 ToolExecutionService。
 */
@Service
open class ToolAuthorizationService(
    private val agentToolRepository: AgentToolRepository
) {
    companion object {
        private const val PERM_PREFIX = "PERM_"
        const val REASON_TOOL_NOT_FOUND = "TOOL_NOT_FOUND"
        const val REASON_TOOL_DISABLED = "TOOL_DISABLED"
        const val REASON_PERMISSION_DENIED = "PERMISSION_DENIED"
    }

    open fun evaluate(
        tenantId: Long,
        name: String,
        authorities: Collection<GrantedAuthority>
    ): ToolAuthorization {
        val tool = agentToolRepository.findByTenantAndName(tenantId, name)
            ?: return ToolAuthorization.Denied(
                REASON_TOOL_NOT_FOUND, "工具不存在: $name", null)

        if (!tool.isEnabled()) {
            return ToolAuthorization.Denied(
                REASON_TOOL_DISABLED, "工具已禁用或删除: $name", tool.requiredPermission)
        }

        val required = tool.requiredPermission
        if (!required.isNullOrBlank()) {
            val requiredAuthority = "$PERM_PREFIX$required"
            if (authorities.none { it.authority == requiredAuthority }) {
                return ToolAuthorization.Denied(
                    REASON_PERMISSION_DENIED, "缺少工具权限: $required", required)
            }
        }
        return ToolAuthorization.Allowed(tool)
    }
}
