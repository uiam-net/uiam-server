package net.uiam.authn.flow.engine

import net.uiam.authn.flow.domain.entity.AuthnFlowEntity
import net.uiam.authn.flow.domain.enums.FlowDesignationEnum
import net.uiam.authn.flow.domain.req.FlowInstanceCreateReq
import net.uiam.authn.flow.repository.AuthnAppFlowBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowRepository
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * flow 选择解析器（task-10，spec §五）
 *
 * 创建 flow 会话时按序解析目标 flow，先命中先用：
 * 1. 请求显式 flow_slug（租户内优先，系统内置回退）；
 * 2. 应用绑定：clientId/app_uuid → application 内部 id →（application_id,
 *    designation=AUTHENTICATION）→ 绑定的 flow_slug；
 * 3. designation 默认：（fallbackTenantId, 'default-authentication'）；
 * 4. 系统内置默认：（0, 'default-authentication'，system=true）。
 *
 * 全部落空 → throwError(FLOW_NOT_FOUND)。已禁用 / 已软删的 flow 不参与命中。
 *
 * @param appInternalIdResolver clientId/app_uuid → application.id（自然键 → 内部雪花 id），
 *   Spring 装配时绑既有 ApplicationRepository 查询；返回 null 视为无应用绑定，直接走默认流程
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
class FlowResolver(
    private val flowRepo: AuthnFlowRepository,
    private val appBindingRepo: AuthnAppFlowBindingRepository,
    private val appInternalIdResolver: (String) -> Long?,
) {

    /**
     * 解析目标 flow；[fallbackTenantId] 为 RequestContext 解析出的租户内部 id
     * （匿名入口 null——此时显式 slug 只命中系统内置流程）
     */
    fun resolve(req: FlowInstanceCreateReq, fallbackTenantId: Long?): AuthnFlowEntity {
        // 1. 显式 flow_slug
        req.flowSlug?.takeIf { it.isNotBlank() }?.let { slug ->
            resolveSlug(slug, fallbackTenantId)?.let { return it }
        }

        // 2. 应用绑定（application_id, designation=AUTHENTICATION）→ flow_slug
        val appKey = req.clientId?.takeIf { it.isNotBlank() } ?: req.appUuid?.takeIf { it.isNotBlank() }
        if (appKey != null) {
            val appId = appInternalIdResolver(appKey)
            if (appId != null) {
                val boundSlug = appBindingRepo.findByApplication(appId, FlowDesignationEnum.AUTHENTICATION.name)
                    ?.takeIf { it.isActive() }
                    ?.flowSlug
                    ?.takeIf { it.isNotBlank() }
                if (boundSlug != null) {
                    resolveSlug(boundSlug, fallbackTenantId)?.let { return it }
                }
            }
        }

        // 3. 租户内 designation 默认流程
        if (fallbackTenantId != null) {
            flowRepo.findByTenantAndSlug(fallbackTenantId, DEFAULT_FLOW_SLUG)
                ?.takeIf { it.isActive() }
                ?.let { return it }
        }

        // 4. 系统内置默认流程（tenant_id=0 且 system=true）
        flowRepo.findSystemBySlug(DEFAULT_FLOW_SLUG)
            ?.takeIf { it.isActive() }
            ?.let { return it }

        throwError(ErrorCodeEnum.FLOW_NOT_FOUND, "未找到可用认证流程")
    }

    /** slug → flow：租户内优先，系统内置回退（租户 id 未知时只查系统内置） */
    private fun resolveSlug(slug: String, tenantId: Long?): AuthnFlowEntity? {
        tenantId?.let {
            flowRepo.findByTenantAndSlug(it, slug)?.takeIf { f -> f.isActive() }?.let { f -> return f }
        }
        return flowRepo.findSystemBySlug(slug)?.takeIf { it.isActive() }
    }

    companion object {
        /** designation 默认流程 slug（spec §五） */
        const val DEFAULT_FLOW_SLUG = "default-authentication"
    }
}
