package net.uiam.authn.controller

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.authn.domain.req.TemplateInstantiateReq
import net.uiam.authn.domain.resp.AppTemplateResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.domain.resp.TemplateVerifyResp
import net.uiam.authn.service.IAppTemplateService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.core.context.UserContext
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.*

/**
 * 租户管理员 - 应用模板控制器
 *
 * 模板是"从目录新建应用"的快捷入口：
 * - 查询模板目录（含停用占位模板，标 enabled=false，供管理端目录页整体渲染）
 * - 校验模板配置（实例化前的连接探测）
 * - 从模板实例化应用（返回一次性密钥响应，明文 client_secret 仅本次返回）
 *
 * 路径前缀：/admv1/app-templates
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
@Tag(name = "应用模板", description = "从模板目录新建应用：目录、配置校验、实例化")
@RestController
@RequestMapping("/admv1/app-templates")
@PreAuthorize("hasAnyAuthority('ROLE_tenant_admin','ROLE_system_admin')")
open class AppTemplateController(
    private val appTemplateService: IAppTemplateService
) {

    /**
     * 查询应用模板目录。
     *
     * 返回全量模板（含 enabled=false 的占位模板，如 P2 SAML 模板），按 sort_order 升序。
     */
    @Operation(summary = "查询应用模板目录", description = "返回全量模板（含停用占位模板，标 enabled:false），按 sort_order 升序")
    @GetMapping
    fun listTemplates(): PageResult<AppTemplateResp> {
        return (appTemplateService.listTemplates()).toPageAll()
    }

    /**
     * 从模板实例化应用。
     *
     * 授权类型/scopes 由模板 protocol 决定，调用方只提供展示名与模板配置；
     * 返回一次性密钥响应（明文 client_secret 仅本次返回，之后只存 {bcrypt} 哈希）。
     */
    @Operation(
        summary = "从模板实例化应用",
        description = "以模板派生应用创建（grantTypes/scopes 按模板 protocol 决定）；client_secret 明文仅本次响应返回一次"
    )
    @PostMapping("/{code}/instantiate")
    @RequiresPermission(value = ["tenant:app_template:manage"])
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.CREATE,
        module = "应用模板",
        description = "从模板实例化应用",
        targetType = "ApplicationTemplate",
        targetId = "#code",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = false,
        recordBody = true,
        // 响应含一次性 client_secret；config 为自由 Map，静态覆盖 secret 类常见 key 名
        // （configSchema type=secret 的 key 命中同名字段即脱敏；与 createApplication 的脱敏惯例一致）
        sensitiveFields = ["client_secret", "clientSecret", "secret", "password", "token", "credential"]
    )
    fun instantiateFromTemplate(
        @PathVariable("code") code: String,
        @RequestBody request: TemplateInstantiateReq
    ): ApplicationSecretResp {
        val tenantId = UserContext.requireTenantId().toString()
        return appTemplateService.instantiate(tenantId, code, request)
    }

    /**
     * 校验模板配置（实例化前的连接探测，checks 逐项聚合，不抛网络异常）。
     */
    @Operation(summary = "校验模板配置", description = "按模板 protocol 真实探测配置（OIDC discovery / HEADER domain / LINK launchUrl），逐项聚合")
    @PostMapping("/{code}/verify")
    @RequiresPermission(value = ["tenant:app_template:manage"])
    fun verifyTemplate(
        @PathVariable("code") code: String,
        @RequestBody request: TemplateInstantiateReq
    ): TemplateVerifyResp {
        return appTemplateService.verifyConfig(code, request)
    }
}
