package net.uiam.bridge.security

import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.stereotype.Component
import net.uiam.bridge.repository.BridgeSidecarApplicationRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceRepository

/**
 * Sidecar 运行面强绑定守卫（fail-closed）。
 *
 * `/v1/bridge/sources/{sourceUuid}/...` 只允许该源专属 M2M 应用签发的 JWT 调用
 * （spec §4.3.B 强绑定守卫）。[requireBound] 在每个运行面方法的第一行调用，
 * 返回通过校验的源实体；任何不匹配一律 `403 bridge_source_forbidden`
 * （同一文案，不泄露不匹配的具体原因），仅未知源 uuid 走
 * `404 identity_source_not_found`。缺认证主体同样按拒绝处理。
 *
 * 校验链：
 * 1. 源存在（uuid，软删过滤内）；
 * 2. `type = erp_sidecar` 且 `status = 1` 且带 `sidecar_application_id`；
 * 3. `authn_applications` 行存在且 `client_id ==` JWT `client_id` claim
 *    （缺失时回退 `azp`）；
 * 4. JWT `tenant_id` claim == `source.tenantId`。
 *
 * @author UIAM Team
 */
@Component
open class BridgeSourceGuard(
    private val identitySourceRepository: IdentitySourceRepository,
    private val sidecarApplicationRepository: BridgeSidecarApplicationRepository,
) {

    /**
     * 校验当前请求是 [sourceUuid] 源的绑定 Sidecar 凭证；返回通过校验的源实体。
     *
     * 源查询必须绕过请求租户谓词（[runWithoutTenantContext]）：uuid 全局唯一，租户绑定校验
     * 由下方「JWT tenant_id ↔ source.tenantId」fail-closed 比较执行——跨租户 token 必须
     * 403 bridge_source_forbidden（本类契约），而非被租户作用域查找提前折算成
     * 404 identity_source_not_found（Task 12 E2E 实证：SpaceContextFilter 按 JWT 设置
     * 请求租户后，作用域查找让跨租户负例走错出口）。
     */
    open fun requireBound(sourceUuid: String): IdentitySourceEntity =
        requireBoundClient(sourceUuid, SOURCE_TYPE_SIDECAR)

    open fun requireScimSource(sourceUuid: String): IdentitySourceEntity =
        requireBoundClient(sourceUuid, IdentitySourceRepository.SOURCE_TYPE_SCIM)

    private fun requireBoundClient(sourceUuid: String, sourceType: String): IdentitySourceEntity {
        val authentication = SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken
            ?: forbidden()
        val source = runWithoutTenantContext { identitySourceRepository.findByUuid(sourceUuid) }
            ?: throwError(ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND, "身份源不存在: $sourceUuid")

        if (source.type != sourceType || source.status != SOURCE_STATUS_ENABLED) forbidden()
        val applicationId = source.sidecarApplicationId ?: forbidden()

        val claims = authentication.token.claims
        val claimedClientId = (claims[CLAIM_CLIENT_ID] as? String)
            ?: (claims[CLAIM_AZP] as? String)
            ?: forbidden()
        val boundClientId = sidecarApplicationRepository.findClientIdById(applicationId)
        if (boundClientId.isNullOrBlank() || boundClientId != claimedClientId) forbidden()

        val claimedTenantId = (claims[CLAIM_TENANT_ID] as? String)
            ?: (claims[CLAIM_TENANT_ID] as? Number)?.toString()
        if (claimedTenantId.isNullOrBlank() || claimedTenantId != source.tenantId.toString()) forbidden()

        return source
    }

    /** 唯一拒绝出口：不区分具体原因（fail-closed，避免泄露匹配失败点）。 */
    private fun forbidden(): Nothing =
        throwError(ErrorCodeEnum.BRIDGE_SOURCE_FORBIDDEN, FORBIDDEN_MESSAGE)

    /**
     * 清空租户 id 后执行 [block]，结束恢复原上下文。
     *
     * KEY_BYPASS_TENANT_FILTER（runWithoutTenantFilter）只约束 TenantScopeVisitListener 的
     * DETECT 检查，不参与查询构建——租户谓词在 andTenantIdIfScoped 构建期直接读
     * RequestContext.getTenantId()（Task 12 E2E run 5 实证：仅设 bypass 标志时跨租户
     * 负例仍 404）。此处以「tenantId=null 的快照」重建 ThreadLocal，让
     * andTenantIdIfScoped 不追加租户等值谓词；bypass 标志同时抑制 DETECT 噪音。
     * 仅限守卫内单查询使用，finally 恢复请求原租户身份。
     */
    private inline fun <T> runWithoutTenantContext(block: () -> T): T {
        val snapshot = RequestContext.getSnapshot()
        // copy() 对 MutableMap 字段是浅拷贝（共享引用），attributes 必须显式重建，
        // 否则 bypass 标志会随原快照泄漏进恢复后的请求上下文
        val cleared = snapshot.copy(
            tenantId = null,
            attributes = snapshot.attributes.toMutableMap()
                .apply { put(RequestContext.KEY_BYPASS_TENANT_FILTER, true) },
        )
        RequestContext.restoreFrom(cleared)
        return try {
            block()
        } finally {
            RequestContext.restoreFrom(snapshot)
        }
    }

    private companion object {
        const val SOURCE_TYPE_SIDECAR = IdentitySourceRepository.SOURCE_TYPE_SIDECAR
        const val SOURCE_STATUS_ENABLED = 1
        const val CLAIM_CLIENT_ID = "client_id"
        const val CLAIM_AZP = "azp"
        const val CLAIM_TENANT_ID = "tenant_id"
        const val FORBIDDEN_MESSAGE = "Sidecar 凭证与该身份源不匹配"
    }
}
