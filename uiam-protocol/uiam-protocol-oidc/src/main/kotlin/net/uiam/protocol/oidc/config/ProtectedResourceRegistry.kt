package net.uiam.protocol.oidc.config

import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.event.EventListener
import org.springframework.stereotype.Component
import net.uiam.core.context.RequestContext
import net.uiam.core.service.protectedresource.DynamicProtectedResource
import net.uiam.core.service.protectedresource.IDynamicProtectedResourceProvider
import net.uiam.core.service.protectedresource.ToolProviderResourcesChangedEvent
import java.util.concurrent.ConcurrentHashMap
import java.util.stream.Stream

/**
 * 客户端信任等级常量与设置键（Batch 2D，支撑外部 MCP / Codex DCR 客户端分级）。
 */
object ClientTrustLevels {
    const val CLIENT_SETTING_KEY = "uiam.client_trust_level"

    const val FIRST_PARTY_WEB = "FIRST_PARTY_WEB"
    const val VERIFIED_S2S = "VERIFIED_S2S"
    const val EXTERNAL_MCP_CLIENT = "EXTERNAL_MCP_CLIENT"
    const val UNTRUSTED_DCR = "UNTRUSTED_DCR"

    fun fromRegistrationSource(registrationSource: String?): String? = when (registrationSource?.trim()?.lowercase()) {
        "dynamic-open" -> UNTRUSTED_DCR
        "dynamic" -> EXTERNAL_MCP_CLIENT
        else -> null
    }
}

sealed class ProtectedResourceEvaluation {
    data class Allowed(
        val resources: List<String>,
        val effectiveScopes: Set<String>?,
        val requireDpop: Boolean = false
    ) : ProtectedResourceEvaluation()

    data class Denied(
        val errorCode: String,
        val description: String
    ) : ProtectedResourceEvaluation()
}

/**
 * 轻量级受保护资源登记表（Batch 2D，RFC 8707 / RFC 9728；Task 6 动态合并）。
 *
 * - 当 `uiam.oauth2.protected-resources` 为空时，维持零破坏兼容模式（所有合法 URI 均放行）；
 * - 当配置了受保护资源项时，要求携带 `resource` 参数的令牌请求必须命中已登记资源，
 *   并在签发 JWT 前校验 `client_trust_level`、裁剪 `scope` 至资源允许子集。
 *
 * ## Task 6 动态受保护资源（UTIS v1）
 *
 * 经 [IDynamicProtectedResourceProvider]（`ObjectProvider` 注入，实现由
 * `uiam-agent-biz` 基于 `agent_tool_providers` 提供——本模块**不依赖** agent 模块，
 * 只依赖 `uiam-core-api` 端口）按租户读取工具提供方登记的 resource indicator：
 *
 * - 合并规则：[findByResource] 先查静态配置、miss 再查动态缓存；
 * - 缓存：按租户 60s TTL（[ConcurrentHashMap.compute] 原子刷新，线程安全）；
 *   [ToolProviderResourcesChangedEvent]（清单同步/管理面写路径发布）即清空
 *   （[evictDynamicCache]），下一次读取重新加载；
 * - `isEnforced` 总闸 = 静态有登记 **或** 动态非空；**兼容铁律（Review Focus 4）**：
 *   [evaluate] 开头的 `requestedResources.isEmpty()` 放行分支保持不动——不带
 *   `resource` 的普通登录请求（存量 SPA）永远放行，动态行的存在不得改变这一点；
 *   动态行存在但请求资源未登记时仍走 `invalid_target` 拒绝。
 *
 * @author UIAM Team
 */
@Component
open class ProtectedResourceRegistry(
    private val oauth2Properties: OAuth2Properties = OAuth2Properties(),
    private val dynamicResourceProviders: ObjectProvider<IDynamicProtectedResourceProvider> = NO_DYNAMIC_PROVIDERS
) {

    /** 静态/动态资源统一校验视图（trust-level / scope 裁剪 / DPoP 三元组）。 */
    private data class RegisteredResourceView(
        val allowedClientTrustLevels: List<String>,
        val allowedScopes: List<String>,
        val requireDpop: Boolean
    )

    /** 动态资源缓存条目（按租户；60s TTL）。 */
    private data class DynamicCacheEntry(
        val loadedAtMillis: Long,
        val resources: List<DynamicProtectedResource>
    )

    private val dynamicCache = ConcurrentHashMap<Long, DynamicCacheEntry>()

    /** 事件驱动缓存失效（清单同步/管理面写路径的 [ToolProviderResourcesChangedEvent]）。 */
    fun evictDynamicCache() {
        dynamicCache.clear()
    }

    @EventListener
    open fun onToolProviderResourcesChanged(event: ToolProviderResourcesChangedEvent) {
        evictDynamicCache()
    }

    /**
     * 总闸：静态有登记或动态资源非空。`tenantId` 缺省时从 RequestContext 解析
     * （oidc 模块不绑定调用方形态，直接构造（测试）时为 null → 只看静态）。
     */
    fun isEnforced(tenantId: Long? = null): Boolean =
        oauth2Properties.protectedResources.any { it.resource.isNotBlank() } ||
            dynamicRegisteredResources(tenantId).isNotEmpty()

    /** 静态优先合并查找：miss 静态后查动态缓存，动态行投影为同形 [ProtectedResourceProperties]。 */
    fun findByResource(rawResource: String, tenantId: Long? = null): ProtectedResourceProperties? {
        val normalized = ResourceIndicators.parse(listOf(rawResource)).firstOrNull() ?: return null
        oauth2Properties.protectedResources.firstOrNull { entry ->
            entry.resource.isNotBlank() &&
                ResourceIndicators.parse(listOf(entry.resource)).firstOrNull() == normalized
        }?.let { return it }

        return dynamicRegisteredResources(tenantId).firstOrNull { dynamic ->
            ResourceIndicators.parse(listOf(dynamic.resource)).firstOrNull() == normalized
        }?.let { dynamic ->
            ProtectedResourceProperties(
                resource = dynamic.resource,
                allowedScopes = dynamic.allowedScopes,
                allowedClientTrustLevels = dynamic.allowedClientTrustLevels,
                requireDpop = dynamic.requireDpop
            )
        }
    }

    /**
     * RFC 8707 资源指示符校验（签发前）。
     *
     * 兼容铁律：`requestedResources.isEmpty()` → 恒放行（不带 resource 的普通请求，
     * 存量 SPA 登录全靠这一支，动态行存在与否都不得改变）；其次未启用（静态空 +
     * 动态空）→ 恒放行（今日行为）。启用后每个请求资源必须命中静态或动态登记，
     * 未命中 → `invalid_target`；命中后依次校验信任等级 / 裁剪 scope / 聚合 DPoP。
     */
    fun evaluate(
        requestedResources: List<String>,
        requestedScopes: Set<String>,
        clientTrustLevel: String?,
        tenantId: Long? = null
    ): ProtectedResourceEvaluation {
        if (requestedResources.isEmpty()) {
            return ProtectedResourceEvaluation.Allowed(requestedResources, null, false)
        }

        val dynamicResources = dynamicRegisteredResources(tenantId)
        if (oauth2Properties.protectedResources.none { it.resource.isNotBlank() } && dynamicResources.isEmpty()) {
            return ProtectedResourceEvaluation.Allowed(requestedResources, null, false)
        }

        val normalizedTrust = clientTrustLevel?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        var effectiveScopes: Set<String>? = null
        var requireDpop = false

        for (res in requestedResources) {
            val normalized = ResourceIndicators.parse(listOf(res)).firstOrNull()
                ?: return ProtectedResourceEvaluation.Denied(
                    "invalid_target",
                    "未登记的受保护资源（RFC 8707）: $res"
                )
            val registered: RegisteredResourceView = staticView(normalized)
                ?: dynamicResources.firstOrNull { ResourceIndicators.parse(listOf(it.resource)).firstOrNull() == normalized }
                    ?.let { RegisteredResourceView(it.allowedClientTrustLevels, it.allowedScopes, it.requireDpop) }
                ?: return ProtectedResourceEvaluation.Denied(
                    "invalid_target",
                    "未登记的受保护资源（RFC 8707）: $res"
                )

            if (registered.allowedClientTrustLevels.isNotEmpty()) {
                val allowedLevels = registered.allowedClientTrustLevels.map { it.trim().uppercase() }.toSet()
                val actualLevel = normalizedTrust ?: ClientTrustLevels.FIRST_PARTY_WEB
                if (actualLevel !in allowedLevels) {
                    return ProtectedResourceEvaluation.Denied(
                        "access_denied",
                        "客户端信任等级 $actualLevel 不允许访问受保护资源: $res"
                    )
                }
            }

            if (registered.allowedScopes.isNotEmpty()) {
                val resourceScopes = registered.allowedScopes.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
                val base = effectiveScopes ?: requestedScopes
                if (base.isNotEmpty()) {
                    val intersected = base.intersect(resourceScopes)
                    if (intersected.isEmpty()) {
                        return ProtectedResourceEvaluation.Denied(
                            "invalid_scope",
                            "请求的 scope 超出受保护资源允许范围: $res"
                        )
                    }
                    effectiveScopes = intersected
                } else {
                    effectiveScopes = resourceScopes
                }
            }

            if (registered.requireDpop) {
                requireDpop = true
            }
        }

        return ProtectedResourceEvaluation.Allowed(requestedResources, effectiveScopes, requireDpop)
    }

    // ================================ 动态资源缓存（60s TTL，线程安全） ================================

    /**
     * 按租户读取动态资源（带缓存）。`tenantId` 为 null（无 RequestContext 上下文，
     * 如直构造的测试）时返回空——动态行不跨租户模糊匹配。
     *
     * 刷新走 [ConcurrentHashMap.compute]（同租户原子，重复加载互斥）；
     * TTL 内直接命中缓存，过期重载；事件（[evictDynamicCache]）即失效。
     */
    private fun dynamicRegisteredResources(tenantId: Long?): List<DynamicProtectedResource> {
        val effectiveTenantId = tenantId ?: runCatching { RequestContext.getTenantId() }.getOrNull()
            ?: return emptyList()
        val cached = dynamicCache[effectiveTenantId]
        if (cached != null && System.currentTimeMillis() - cached.loadedAtMillis < DYNAMIC_CACHE_TTL_MILLIS) {
            return cached.resources
        }
        return dynamicCache.compute(effectiveTenantId) { _, existing ->
            if (existing != null && System.currentTimeMillis() - existing.loadedAtMillis < DYNAMIC_CACHE_TTL_MILLIS) {
                existing
            } else {
                DynamicCacheEntry(System.currentTimeMillis(), loadDynamicResources(effectiveTenantId))
            }
        }?.resources ?: emptyList()
    }

    /** 逐 provider 加载并做故障隔离（单 provider 失败不拖垮整表，按空集处理）。 */
    private fun loadDynamicResources(tenantId: Long): List<DynamicProtectedResource> =
        dynamicResourceProviders.stream()
            .flatMap { provider ->
                runCatching { provider.findEnabledResources(tenantId).stream() }
                    .getOrElse { Stream.empty() }
            }
            .toList()

    private fun staticView(normalized: String): RegisteredResourceView? =
        oauth2Properties.protectedResources.firstOrNull { entry ->
            entry.resource.isNotBlank() &&
                ResourceIndicators.parse(listOf(entry.resource)).firstOrNull() == normalized
        }?.let {
            RegisteredResourceView(it.allowedClientTrustLevels, it.allowedScopes, it.requireDpop)
        }

    companion object {
        /** 动态资源缓存 TTL（毫秒）。 */
        private const val DYNAMIC_CACHE_TTL_MILLIS = 60_000L

        /**
         * 直构造（测试/次级构造器）时的空 provider 集；Spring 装配时由容器注入真实的
         * [ObjectProvider]（实现 bean 在 `uiam-agent-biz`，boot 模块两者都可见）。
         */
        private val NO_DYNAMIC_PROVIDERS = object : ObjectProvider<IDynamicProtectedResourceProvider> {
            override fun stream(): Stream<IDynamicProtectedResourceProvider> = Stream.empty()
        }
    }
}
