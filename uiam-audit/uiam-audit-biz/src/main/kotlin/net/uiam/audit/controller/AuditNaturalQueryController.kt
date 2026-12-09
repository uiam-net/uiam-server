package net.uiam.audit.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.domain.req.AuditNaturalQueryReq
import net.uiam.audit.domain.resp.AuditNaturalQueryResp
import net.uiam.audit.service.impl.AuditNaturalQueryService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.util.SecurityUtils

/**
 * 审计自然语言查询 Controller（audit-nl-query P8）
 *
 * 管理端用自然语言查审计日志：LLM 仅翻译受限查询参数，结果行来自
 * 真实审计查询（零写入）。租户闸沿用 AuditLogController.resolveTenantCode
 * 语义：system_admin 可全局查询（tenantCode=null），其余强制当前租户码。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Tag(name = "🚨 安全告警", description = "安全事件告警与处置")
@RestController
class AuditNaturalQueryController(
    private val naturalQueryService: AuditNaturalQueryService
) {

    private fun isSystemAdmin(): Boolean = SecurityUtils.hasRole("system_admin")

    /** 与 AuditLogController.resolveTenantCode 同语义：system_admin 全局，其余强制当前租户 */
    private fun resolveTenantCode(): String? =
        if (isSystemAdmin()) {
            RequestContext.getTenantCode().ifBlank { null }
        } else {
            RequestContext.getTenantCode().ifBlank {
                throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "无法获取当前租户代码")
            }
        }

    @Operation(
        summary = "AI 审计自然语言查询",
        description = "把自然语言问题翻译成受限审计查询参数（枚举白名单 + 数值钳制），" +
            "执行真实审计查询并回传结果行与参数回显；零写入"
    )
    @PostMapping("/admv1/audit-logs/nl-query")
    @RequiresPermission(value = ["tenant:audit:view"])
    fun answer(@RequestBody req: AuditNaturalQueryReq): AuditNaturalQueryResp =
        naturalQueryService.answer(req.question, resolveTenantCode())
}
