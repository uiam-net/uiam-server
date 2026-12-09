package net.uiam.agent.controller.adm

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.slf4j.LoggerFactory
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.domain.req.template.AgentTemplateCreateReq
import net.uiam.agent.domain.req.template.AgentTemplateUpdateReq
import net.uiam.agent.domain.resp.AgentTemplateResp
import net.uiam.agent.service.IAgentTemplateService
import net.uiam.audit.annotation.Audited
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests

/**
 * 管理端 - Agent 模板（AI 服务定义）Controller
 *
 * 提供 Agent 模板（权限包 + 行为边界 + 治理默认值）的 CRUD。
 * 版本化语义：同 code 的修订走"新版本行"（新建 code+version 行），
 * 更新端点不改 code/version。
 *
 * 路径前缀：/admv1/agent-templates
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@Tag(name = "🧩 Agent 模板", description = "AI 服务定义（AgentTemplate）CRUD 与版本管理")
@RestController
@RequestMapping("/admv1/agent-templates")
class AgentTemplateController(
    private val agentTemplateService: IAgentTemplateService
) {

    private val logger = LoggerFactory.getLogger(AgentTemplateController::class.java)

    /**
     * 分页查询 Agent 模板
     *
     * 标准参数：q(关键词)/filter(RSQL)/sort/page/size
     */
    @GetMapping
    @Operation(
        summary = "分页查询 Agent 模板",
        description = "分页查询当前租户私有模板与 tenant_id=0 的系统内置模板。" +
            "标准参数：q(关键词)/filter(RSQL)/sort/page/size"
    )
    fun page(
        @Parameter(description = "关键词（编码/名称）") @RequestParam(required = false) q: String?,
        @Parameter(description = "RSQL 过滤（AND 子集）") @RequestParam(required = false) filter: String?,
        @Parameter(description = "排序，如 code,-created_at") @RequestParam(required = false) sort: String?,
        @Parameter(description = "页码（1-based）") @RequestParam(required = false) page: Long?,
        @Parameter(description = "每页大小") @RequestParam(required = false) size: Long?
    ): PageResult<AgentTemplateResp> {
        return agentTemplateService.pageByFilter(
            filter = filter,
            q = q,
            sort = sort,
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size)
        )
    }

    /**
     * 查询模板详情
     *
     * GET /admv1/agent-templates/{id}
     */
    @GetMapping("/{id}")
    @Operation(summary = "查询模板详情", description = "根据模板 UUID 查询详细信息")
    fun get(
        @Parameter(description = "模板 UUID") @PathVariable("id") id: String
    ): AgentTemplateResp {
        return agentTemplateService.getByUuid(id)
            ?: throwError(ErrorCodeEnum.AGENT_TEMPLATE_NOT_FOUND, "Agent 模板不存在: $id")
    }

    /**
     * 创建模板
     *
     * POST /admv1/agent-templates
     */
    @PostMapping
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.CREATE,
        module = "Agent模板",
        description = "创建 Agent 模板",
        targetType = "AgentTemplate",
        targetId = "#result.id",
        targetName = "#result.code",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordBody = true,
        sensitiveFields = ["roleIds"]
    )
    @RequiresPermission(value = ["tenant:agent_template:create"])
    @Operation(summary = "创建 Agent 模板", description = "创建一个新的 AI 服务定义（同 code+version 唯一）")
    fun create(@Valid @RequestBody request: AgentTemplateCreateReq): AgentTemplateResp {
        logger.info("创建 Agent 模板: code={}, version={}", request.code, request.version)
        return agentTemplateService.create(request)
    }

    /**
     * 更新模板治理元数据
     *
     * PUT /admv1/agent-templates/{id}
     */
    @PutMapping("/{id}")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "Agent模板",
        description = "更新 Agent 模板（code/version 不可变，改版本走新版本行）",
        targetType = "AgentTemplate",
        targetId = "#id",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordBody = true
    )
    @RequiresPermission(value = ["tenant:agent_template:update"])
    @Operation(
        summary = "更新 Agent 模板",
        description = "更新治理元数据（display_name/description/scopes/boundary/risk_level/status）；" +
            "code/version 不可变，改版本走新版本行"
    )
    fun update(
        @Parameter(description = "模板 UUID") @PathVariable("id") id: String,
        @Valid @RequestBody request: AgentTemplateUpdateReq
    ): AgentTemplateResp {
        logger.info("更新 Agent 模板: uuid={}", id)
        return agentTemplateService.update(id, request)
            ?: throwError(ErrorCodeEnum.AGENT_TEMPLATE_NOT_FOUND, "Agent 模板不存在: $id")
    }

    /**
     * 删除模板
     *
     * DELETE /admv1/agent-templates/{id}
     */
    @DeleteMapping("/{id}")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.DELETE,
        module = "Agent模板",
        description = "删除 Agent 模板（被 Agent 引用时拒绝）",
        targetType = "AgentTemplate",
        targetId = "#id",
        riskLevel = RiskLevelEnum.HIGH
    )
    @RequiresPermission(value = ["tenant:agent_template:delete"])
    @Operation(summary = "删除 Agent 模板", description = "软删除模板；被 Agent 实例引用时返回 409")
    fun delete(@Parameter(description = "模板 UUID") @PathVariable("id") id: String) {
        logger.info("删除 Agent 模板: uuid={}", id)
        val deleted = agentTemplateService.delete(id)
        if (!deleted) {
            throwError(ErrorCodeEnum.AGENT_TEMPLATE_NOT_FOUND, "Agent 模板不存在或删除失败: $id")
        }
    }
}
