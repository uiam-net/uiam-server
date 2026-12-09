package net.uiam.audit.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.slf4j.LoggerFactory
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.domain.req.IdentityNaturalQueryReq
import net.uiam.audit.domain.resp.IdentityNaturalQueryResp
import net.uiam.audit.service.impl.IdentityNaturalQueryService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * 身份域自然语言查询（identity-nl-query P17，只读不落库）。
 *
 * 租户闸：v1 只查当前租户——tenantId 取 JWT 上下文（requireTenantId），
 * tenantCode 非空强制；不提供 system_admin 全局模式（身份数据跨租户暴露面
 * 大于审计流水，见设计 spec「安全边界」第 3 条）。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
@Tag(name = "🧠 AI 智能查询", description = "身份/权限/风险数据的自然语言查询（AI 仅翻译查询参数，查询确定性执行）")
@RestController
class IdentityNaturalQueryController(
    private val naturalQueryService: IdentityNaturalQueryService
) {

    private val logger = LoggerFactory.getLogger(IdentityNaturalQueryController::class.java)

    @Operation(
        summary = "身份域自然语言查询",
        description = "把管理员的自然语言问题翻译成受限查询意图（角色持有者/权限持有者/休眠成员/风险标签成员），" +
            "确定性执行并返回成员列表；无法映射时返回 status=UNMAPPED。未配置 uiam.ai.llm 时报 AI_NOT_CONFIGURED"
    )
    @PostMapping("/admv1/identity/nl-query")
    @RequiresPermission(value = ["tenant:user:list"])
    fun answer(@RequestBody request: IdentityNaturalQueryReq): IdentityNaturalQueryResp {
        val tenantId = RequestContext.requireTenantId()
        val tenantCode = RequestContext.getTenantCode().ifBlank { null }
            ?: throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "无法获取当前租户代码")
        logger.info("身份自然语言查询: tenantId={}, questionLen={}", tenantId, request.question.length)
        return naturalQueryService.answer(request.question, tenantId, tenantCode)
    }
}
