package net.uiam.core.service.protectedresource

/**
 * 动态受保护资源（UTIS v1 Task 6，RFC 8707 / RFC 9728）。
 *
 * `agent_tool_providers` 行的运行面投影：提供方经清单同步登记自己的
 * resource indicator 后，OIDC 模块的 `ProtectedResourceRegistry` 将其与静态
 * `uiam.oauth2.protected-resources` 配置合并校验。字段语义与静态配置项
 * （`ProtectedResourceProperties`）一一对应。
 *
 * 本文件是三方可见的唯一落点：`uiam-agent-biz`（实现方）与
 * `uiam-protocol-oidc`（消费方）都只依赖 `uiam-core-api`，
 * 两个模块之间不发生直接依赖（跨模块端口）。
 *
 * @author UIAM Team
 */
data class DynamicProtectedResource(
    /** 资源规范 URI（RFC 8707 resource / JWT aud）。 */
    val resource: String,

    /** 允许访问此资源的客户端信任等级白名单（空 = 不限制）。 */
    val allowedClientTrustLevels: List<String>,

    /** 允许签发给此资源的 scope 白名单（空 = 不按资源收紧 scope）。 */
    val allowedScopes: List<String>,

    /** 是否要求 DPoP 证明绑定。 */
    val requireDpop: Boolean,
)

/**
 * 动态受保护资源提供方端口。
 *
 * `uiam-protocol-oidc` 的 `ProtectedResourceRegistry` 经 `ObjectProvider` 注入
 * 本接口的实现（由 `uiam-agent-biz` 基于 `agent_tool_providers` 提供），
 * 按 60s TTL 缓存 + 变更事件失效读取。租户谓词由实现方强制。
 *
 * @author UIAM Team
 */
interface IDynamicProtectedResourceProvider {

    /** 返回租户下全部启用提供方的动态受保护资源（只含 status=1 且未软删的行）。 */
    fun findEnabledResources(tenantId: Long): List<DynamicProtectedResource>
}

/**
 * 工具提供方资源变更事件（清单同步 / 管理面增改删后发布）。
 *
 * `ProtectedResourceRegistry` 以 `@EventListener` 清空动态缓存
 * （`evictDynamicCache`），下一次读取时重新从端口加载。
 *
 * @author UIAM Team
 */
class ToolProviderResourcesChangedEvent(
    /** 变更发生的租户内部 id（供监听方按需做定向失效/日志）。 */
    val tenantId: Long,
)
