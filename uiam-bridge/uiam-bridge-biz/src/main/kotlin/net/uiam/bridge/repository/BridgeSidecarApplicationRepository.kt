package net.uiam.bridge.repository

import org.jooq.DSLContext
import org.springframework.stereotype.Repository
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthnApplications.AUTHN_APPLICATIONS

/**
 * Sidecar M2M 应用只读仓储（authn_applications，桥接域守卫专用）。
 *
 * BridgeSourceGuard 用它把 `identity_identity_sources.sidecar_application_id`
 * 解析回 `client_id`，与请求 JWT 的 `client_id`/`azp` claim 比对（fail-closed）。
 * 每条语句追加租户谓词（[andTenantIdIfScoped]）——RequestContext 无租户时
 * （Sidecar 机器令牌）退化为按内部 id 精确匹配，租户钉死由守卫的
 * `tenant_id` claim 比对兜底。
 *
 * @author UIAM Team
 */
@Repository
open class BridgeSidecarApplicationRepository(
    private val dsl: DSLContext,
) {

    private val t = AUTHN_APPLICATIONS

    /**
     * 内部 id → clientId（应用行不存在/租户不匹配时返回 null，守卫据此拒绝）。
     */
    open fun findClientIdById(id: Long): String? {
        return dsl.select(t.CLIENT_ID)
            .from(t)
            .where(t.ID.eq(id).and(t.STATUS.eq(1)).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(t.CLIENT_ID)
    }
}
