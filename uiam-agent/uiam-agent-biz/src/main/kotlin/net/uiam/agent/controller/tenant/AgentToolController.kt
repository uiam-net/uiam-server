package net.uiam.agent.controller.tenant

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
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.domain.req.AgentToolDescriptionGenerateReq
import net.uiam.agent.domain.req.CreateAgentToolReq
import net.uiam.agent.domain.req.UpdateAgentToolReq
import net.uiam.agent.domain.resp.AgentToolDescriptionSuggestionResp
import net.uiam.agent.domain.resp.AgentToolResp
import net.uiam.agent.service.IAgentToolService
import net.uiam.agent.service.impl.AgentToolDescriptionGenerationService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests

/**
 * 管理端 - MCP 工具管理 Controller
 *
 * 提供 MCP 工具的注册与维护 API（CRUD）。
 *
 * 路径前缀：/admv1/agent-tools
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
@Tag(name = "🤖 MCP 工具管理", description = "MCP Tool 注册、授权配置与维护")
@RestController
@RequestMapping("/admv1/agent-tools")
class AgentToolController(
    private val agentToolService: IAgentToolService,
    private val agentToolDescriptionGenerationService: AgentToolDescriptionGenerationService
) {

    private val logger = LoggerFactory.getLogger(AgentToolController::class.java)

    /**
     * 分页查询工具
     *
     * 标准参数：q(关键词)/filter(RSQL)/sort/page/size；page_num/page_size/keyword
     * 为兼容旧参数，与标准参数合并而非互斥。
     */
    @GetMapping
    @Operation(
        summary = "分页查询工具",
        description = "分页查询当前租户下的 MCP 工具。标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "page_num/page_size/keyword 为兼容旧参数，与标准参数合并而非互斥"
    )
    fun page(
        @Parameter(description = "关键词") @RequestParam(required = false) q: String?,
        @Parameter(description = "RSQL 过滤（AND 子集）") @RequestParam(required = false) filter: String?,
        @Parameter(description = "排序，如 name,-created_at") @RequestParam(required = false) sort: String?,
        @Parameter(description = "页码（1-based）") @RequestParam(required = false) page: Long?,
        @Parameter(description = "每页大小") @RequestParam(required = false) size: Long?,
        @Parameter(description = "当前页（旧参数）") @RequestParam(name = "page_num", defaultValue = "1") pageNum: Long,
        @Parameter(description = "每页大小（旧参数，默认对齐标准 20）") @RequestParam(name = "page_size", defaultValue = "20") pageSize: Long,
        @Parameter(description = "搜索关键词（旧参数）") @RequestParam(required = false) keyword: String?
    ): PageResult<AgentToolResp> {
        logger.info("分页查询 MCP 工具: page={}, size={}", page ?: pageNum, size ?: pageSize)
        return agentToolService.pageByFilter(
            filter = filter,
            q = q ?: keyword,
            sort = sort,
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        )
    }

    /**
     * 查询工具详情
     *
     * GET /admv1/agent-tools/{id}
     */
    @GetMapping("/{id}")
    @Operation(summary = "查询工具详情", description = "根据工具 UUID 查询详细信息")
    fun get(
        @Parameter(description = "工具 UUID") @PathVariable("id") id: String
    ): AgentToolResp {
        return agentToolService.getByUuid(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "工具不存在: $id")
    }

    /**
     * 创建工具
     *
     * POST /admv1/agent-tools
     */
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["tenant:agent_tool:create"])
    @Operation(summary = "创建工具", description = "注册一个新的 MCP 工具")
    fun create(@Valid @RequestBody request: CreateAgentToolReq): AgentToolResp {
        logger.info("创建 MCP 工具: name={}", request.name)
        return agentToolService.create(request)
    }

    /**
     * 更新工具
     *
     * PUT /admv1/agent-tools/{id}
     */
    @PutMapping("/{id}")
    @RequiresPermission(value = ["tenant:agent_tool:update"])
    @Operation(summary = "更新工具", description = "更新 MCP 工具信息")
    fun update(
        @Parameter(description = "工具 UUID") @PathVariable("id") id: String,
        @Valid @RequestBody request: UpdateAgentToolReq
    ): AgentToolResp {
        logger.info("更新 MCP 工具: uuid={}", id)
        return agentToolService.update(id, request)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "工具不存在: $id")
    }

    /**
     * 删除工具
     *
     * DELETE /admv1/agent-tools/{id}
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["tenant:agent_tool:delete"])
    @Operation(summary = "删除工具", description = "软删除指定 MCP 工具")
    fun delete(@Parameter(description = "工具 UUID") @PathVariable("id") id: String) {
        logger.info("删除 MCP 工具: uuid={}", id)
        val deleted = agentToolService.delete(id)
        if (!deleted) {
            throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "工具不存在或删除失败: $id")
        }
    }

    /**
     * AI 生成缺失工具描述建议（只读，不落库）
     *
     * 确认后走既有 PUT /admv1/agent-tools/{id} 回写 description。
     */
    @PostMapping("/descriptions/generate")
    @RequiresPermission(value = ["tenant:agent_tool:update"])
    @Operation(
        summary = "AI 生成缺失工具描述",
        description = "为当前租户内描述为空的自建 MCP 工具批量生成中文用途描述建议；只读不落库，" +
            "确认后调用更新接口回写。未配置 uiam.ai.llm 时报 AI_NOT_CONFIGURED"
    )
    fun generateMissingDescriptions(
        @Valid @RequestBody request: AgentToolDescriptionGenerateReq
    ): AgentToolDescriptionSuggestionResp {
        logger.info("AI 生成 MCP 工具描述: maxCount={}", request.maxCount)
        return agentToolDescriptionGenerationService.generateMissingDescriptions(request)
    }
}
