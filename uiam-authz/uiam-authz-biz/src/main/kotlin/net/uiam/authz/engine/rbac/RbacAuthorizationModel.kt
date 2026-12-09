package net.uiam.authz.engine.rbac

import org.springframework.stereotype.Component
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationModel
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.service.PermissionCheckService

/**
 * RBAC 授权模型（多模型权限系统）：适配存量 RBAC 体系
 *
 * 判定完全委托 [PermissionCheckService.hasPermission]——scope 通配
 * （`all_permissions_scope`）、超管绕过、权限码缓存等存量语义原样保留。
 * 输出只有 PERMIT/DENY 两值（存量语义没有"未命中策略"中间态）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Component
class RbacAuthorizationModel(
    private val permissionCheckService: PermissionCheckService,
) : AuthorizationModel {

    override fun type(): AuthzModelTypeEnum = AuthzModelTypeEnum.RBAC

    override fun evaluate(request: AuthorizationRequest): AuthorizationDecision {
        val explicit = request.explicitAuthorities
        val allowed = if (explicit != null) {
            matchesExplicitAuthorities(explicit, request.action)
        } else {
            permissionCheckService.hasPermission(request.subject.userId, request.action)
        }
        return if (allowed) {
            AuthorizationDecision.permit(type(), "RBAC 命中权限: ${request.action}")
        } else {
            AuthorizationDecision.deny(
                type(),
                "RBAC 未命中权限: ${request.action}",
                reasonCode = "PERMISSION_DENIED",
            )
        }
    }

    private fun matchesExplicitAuthorities(authorities: Collection<String>, action: String): Boolean {
        if (authorities.isEmpty()) return false
        val permRequired = "PERM_$action"
        for (auth in authorities) {
            if (auth == "ROLE_system_admin" || auth == "ROLE_tenant_admin" || auth == "*:*") return true
            if (auth == action || auth == permRequired) return true
            if (auth.endsWith("*")) {
                val prefix = auth.dropLast(1)
                if (action.startsWith(prefix) || permRequired.startsWith(prefix)) return true
            }
        }
        return false
    }
}
