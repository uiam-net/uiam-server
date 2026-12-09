package net.uiam.agent.toolprovider

import org.springframework.stereotype.Component
import net.uiam.core.service.protectedresource.DynamicProtectedResource
import net.uiam.core.service.protectedresource.IDynamicProtectedResourceProvider
import tech.zhenbei.unilibs.common.util.json.JacksonUtils

/**
 * [IDynamicProtectedResourceProvider] 的 agent 侧实现（UTIS v1 Task 6）。
 *
 * 把 `agent_tool_providers` 的启用行（status=1 且未软删，[ToolProviderRepository.
 * findEnabledResourceIndicators] 强制 tenant 谓词）投影为
 * [DynamicProtectedResource]，供 `uiam-protocol-oidc` 的
 * `ProtectedResourceRegistry` 动态合并（60s 缓存 + 变更事件失效）。
 *
 * 行上 `allowed_client_trust_levels` / `allowed_scopes` 落 JSON 数组字符串，
 * 解析失败按空列表处理（空 = 该资源不做对应维度的限制，与静态配置语义一致）；
 * `resource_indicator` 为空的行构不成资源 URI，跳过。
 *
 * @author UIAM Team
 */
@Component
open class AgentToolProviderDynamicResources(
    private val repository: ToolProviderRepository,
) : IDynamicProtectedResourceProvider {

    override fun findEnabledResources(tenantId: Long): List<DynamicProtectedResource> =
        repository.findEnabledResourceIndicators(tenantId).mapNotNull { record ->
            val resource = record.resourceIndicator?.trim()?.takeIf { it.isNotEmpty() }
                ?: return@mapNotNull null
            DynamicProtectedResource(
                resource = resource,
                allowedClientTrustLevels = parseStringList(record.allowedClientTrustLevels),
                allowedScopes = parseStringList(record.allowedScopes),
                requireDpop = record.requireDpop,
            )
        }

    private fun parseStringList(json: String?): List<String> =
        json?.takeIf { it.isNotBlank() }
            ?.let { runCatching { JacksonUtils.parseList(it, String::class.java) }.getOrNull() }
            ?: emptyList()
}
