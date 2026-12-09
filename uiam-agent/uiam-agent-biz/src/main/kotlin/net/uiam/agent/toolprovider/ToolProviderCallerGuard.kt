package net.uiam.agent.toolprovider

import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.stereotype.Component
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.authn.domain.model.ToolPepPolicy
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.common.util.json.JacksonUtils

/**
 * 工具提供方运行面调用守卫（fail-closed，UTIS v1 Task 6）。
 *
 * `/v1/tool-providers` 路径下的运行面只允许持有 `tool_pep_policy.enabled=true` 的
 * PEP 专用 M2M 凭证（`authn_applications.custom_client_metadata.tool_pep_policy`）
 * 调用。[requirePolicy] 在每个运行面方法的第一行调用（后续 discover / org-members
 * resolve 复用），返回解析出的 [ToolPepPolicy]；policy 缺失/禁用或任一 check
 * 不满足一律 `403 tool_provider_forbidden`（统一文案，不泄露匹配失败点，
 * 照 `BridgeSourceGuard` 语义）。
 *
 * 租户语义：[requireTenantId] 从**已验签 JWT** 的 `tenant_id` claim 恢复
 * （SpaceContextFilter 同源），绝不读客户端可自报的请求头。
 *
 * @author UIAM Team
 */
@Component
open class ToolProviderCallerGuard(
    private val agentIdentityRepository: AgentIdentityRepository,
    private val toolProviderRepository: ToolProviderRepository,
) {

    /**
     * 解析调用方 PEP 策略并逐项校验 [checks]（如 `{ it.allowManifestSync }`）。
     *
     * 解析链：JWT `client_id`（缺席回退 `azp`）→
     * [AgentIdentityRepository.findBrokerApplicationByClientId] →
     * `custom_client_metadata` → [ToolPepPolicy.fromMetadata]（`enabled != true`
     * 时返回 null → fail-closed）。
     */
    open fun requirePolicy(jwt: Jwt?, vararg checks: (ToolPepPolicy) -> Boolean): ToolPepPolicy {
        val clientId = jwt?.claims?.get(CLAIM_CLIENT_ID)?.toString()?.takeIf { it.isNotBlank() }
            ?: jwt?.claims?.get(CLAIM_AZP)?.toString()?.takeIf { it.isNotBlank() }
            ?: forbidden()
        val application = runCatching { agentIdentityRepository.findBrokerApplicationByClientId(clientId) }
            .getOrNull()
            ?: forbidden()
        val metadata = application.customClientMetadata
            ?.takeIf { it.isNotBlank() }
            ?.let { raw -> runCatching { JacksonUtils.parseMap(raw) }.getOrNull() }
        val policy = ToolPepPolicy.fromMetadata(metadata) ?: forbidden()
        if (checks.any { !it(policy) }) forbidden()
        return policy
    }

    /** 从已验签 JWT 的 `tenant_id` claim 解析租户内部 id（String/Number 双形态）。 */
    open fun requireTenantId(jwt: Jwt?): Long {
        val claimed = jwt?.claims?.get(CLAIM_TENANT_ID)
        return (claimed as? Number)?.toLong()
            ?: (claimed as? String)?.trim()?.toLongOrNull()
            ?: forbidden()
    }

    /**
     * 租户内按 code 解析**启用中**的提供方行（status=1 且未软删，tenant 谓词强制）。
     * 不存在或已停用一律 404，不区分具体原因（对 PEP 凭证不泄露行存在性差异）。
     */
    open fun requireEnabledProvider(tenantId: Long, providerCode: String): ToolProviderRecord =
        toolProviderRepository.findByCode(tenantId, providerCode)?.takeIf { it.status == 1 }
            ?: throwError(ErrorCodeEnum.TOOL_PROVIDER_NOT_FOUND, "工具提供方不存在或已停用: $providerCode")

    /** 唯一拒绝出口：不区分具体原因（fail-closed，避免泄露匹配失败点）。 */
    private fun forbidden(): Nothing =
        throwError(ErrorCodeEnum.TOOL_PROVIDER_FORBIDDEN, "调用方凭证与该工具提供方操作不匹配")

    private companion object {
        const val CLAIM_CLIENT_ID = "client_id"
        const val CLAIM_AZP = "azp"
        const val CLAIM_TENANT_ID = "tenant_id"
    }
}
