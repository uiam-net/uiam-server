package net.uiam.authn.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.authn.domain.req.RegistrationTokenIssueReq
import net.uiam.authn.domain.resp.RegistrationTokenResp
import net.uiam.authn.domain.resp.RegistrationTokenSecretResp
import net.uiam.authn.service.IRegistrationTokenService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.UserContext

/**
 * 租户管理员 - RFC 7591 注册令牌控制器（S091 动态客户端注册）
 *
 * 为集成方签发一次性/限额注册令牌（`rt-` 前缀），集成方携令牌调
 * `POST /oidc/register`（RFC 7591）自助注册 OAuth 客户端；产出的应用
 * 归属本租户，来源标注 `dynamic`。
 *
 * 路径前缀：/admv1/registration-tokens
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
@Tag(name = "🔌 应用管理", description = "租户管理员 RFC 7591 注册令牌签发/管理")
@RestController
@RequestMapping("/admv1/registration-tokens")
@PreAuthorize("hasAnyAuthority('ROLE_tenant_admin','ROLE_system_admin')")
open class OAuth2RegistrationTokenController(
    private val registrationTokenService: IRegistrationTokenService
) {

    @Operation(summary = "签发注册令牌", description = "签发 RFC 7591 初始访问令牌；明文 rt- 令牌仅本次响应返回一次")
    @PostMapping
    @RequiresPermission(value = ["tenant:application:create"])
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.CREATE,
        module = "应用管理",
        description = "签发 RFC 7591 注册令牌 #{request.name}",
        targetType = "RegistrationToken",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = false,
        recordBody = true,
        sensitiveFields = ["token"]
    )
    fun issue(@Valid @RequestBody request: RegistrationTokenIssueReq): RegistrationTokenSecretResp {
        val tenantId = UserContext.requireTenantId().toString()
        return registrationTokenService.issue(tenantId, request)
    }

    @Operation(summary = "查询注册令牌列表", description = "本租户全部注册令牌（签发时间倒序，不含明文/哈希）")
    @GetMapping
    fun list(): List<RegistrationTokenResp> {
        val tenantId = UserContext.requireTenantId().toString()
        return registrationTokenService.list(tenantId)
    }

    @Operation(summary = "吊销注册令牌", description = "吊销后该令牌立即无法用于动态注册")
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["tenant:application:token:revoke"])
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.DELETE,
        module = "应用管理",
        description = "吊销 RFC 7591 注册令牌 #{id}",
        targetType = "RegistrationToken",
        riskLevel = RiskLevelEnum.MEDIUM
    )
    fun revoke(@PathVariable("id") id: String): Map<String, Any> {
        val tenantId = UserContext.requireTenantId().toString()
        val revoked = registrationTokenService.revoke(tenantId, id)
        return mapOf("success" to revoked)
    }
}
