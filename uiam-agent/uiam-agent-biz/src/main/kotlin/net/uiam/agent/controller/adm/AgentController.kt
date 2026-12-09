package net.uiam.agent.controller.adm

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.slf4j.LoggerFactory
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.domain.req.AgentAutonomyUpdateReq
import net.uiam.agent.domain.req.AgentInstantiateReq
import net.uiam.agent.domain.req.AgentRotateCredentialsReq
import net.uiam.agent.domain.req.AgentToolCallDigestReq
import net.uiam.agent.domain.req.AgentTransferOwnerReq
import net.uiam.agent.domain.req.AgentUpdateReq
import net.uiam.agent.domain.resp.AgentCredentialResp
import net.uiam.agent.domain.resp.AgentToolCallDigestResp
import net.uiam.agent.domain.resp.AgentInstantiateResp
import net.uiam.agent.domain.resp.AgentResp
import net.uiam.agent.service.IAgentService
import net.uiam.agent.service.impl.AgentToolCallDigestService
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
 * 管理端 - Agent（数字员工主体）Controller
 *
 * Agent 治理登记行（identity_agent_identities）的管理面：模板实例化、
 * 分页/详情查询、治理元数据更新、生命周期状态机（suspend/activate/retire）、
 * owner 转移与凭据轮换。旧 AIC 登记端点（/admv1/agent-identities）保留兼容，
 * 新接入一律走本控制器。
 *
 * UUID-only 契约：自标识与关联一律 uuid（String），一次性明文 client_secret
 * 仅出现在实例化与轮换响应中，绝不落日志/审计/事件。
 *
 * 路径前缀：/admv1/agents
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@Tag(name = "🤖 Agent 管理", description = "数字员工主体（Agent）实例化、查询、治理与生命周期管理")
@RestController
@RequestMapping("/admv1/agents")
class AgentController(
    private val agentService: IAgentService,
    private val toolCallDigestService: AgentToolCallDigestService
) {

    private val logger = LoggerFactory.getLogger(AgentController::class.java)

    /**
     * 分页查询 Agent
     *
     * 标准参数：q(关键词)/filter(RSQL)/sort/page/size
     */
    @GetMapping
    @Operation(
        summary = "分页查询 Agent",
        description = "分页查询当前租户的 Agent 登记行。" +
            "标准参数：q(关键词)/filter(RSQL)/sort/page/size；filter 白名单：" +
            "lifecycle_status/agent_code/external_agent_system/aic_status/created_at/updated_at"
    )
    fun page(
        @Parameter(description = "关键词（agent 编码/展示名）") @RequestParam(required = false) q: String?,
        @Parameter(description = "RSQL 过滤（AND 子集）") @RequestParam(required = false) filter: String?,
        @Parameter(description = "排序，如 agent_code,-created_at") @RequestParam(required = false) sort: String?,
        @Parameter(description = "页码（1-based）") @RequestParam(required = false) page: Long?,
        @Parameter(description = "每页大小") @RequestParam(required = false) size: Long?
    ): PageResult<AgentResp> {
        return agentService.pageByFilter(
            filter = filter,
            q = q,
            sort = sort,
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size)
        )
    }

    /**
     * 查询 Agent 详情
     *
     * GET /admv1/agents/{id}
     */
    @GetMapping("/{id}")
    @Operation(summary = "查询 Agent 详情", description = "根据 Agent UUID 查询登记行详细信息")
    fun get(
        @Parameter(description = "Agent UUID") @PathVariable("id") id: String
    ): AgentResp {
        return agentService.getByUuid(id)
            ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "Agent 不存在: $id")
    }

    /**
     * 从模板实例化 Agent
     *
     * POST /admv1/agents
     */
    @PostMapping
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.CREATE,
        module = "Agent管理",
        description = "实例化 Agent",
        targetType = "Agent",
        targetId = "#result.agent.id",
        targetName = "#result.agent.agentCode",
        riskLevel = RiskLevelEnum.HIGH,
        recordBody = true,
        // 响应携带一次性 client_secret（recordResponse 关闭不落审计）；请求体本身
        // 无 secret，敏感字段列表为纵深防御（含 snake_case 序列化形态）
        sensitiveFields = ["password", "secret", "token", "credential", "clientSecret", "client_secret"]
    )
    @RequiresPermission(value = ["tenant:agent:create"])
    @Operation(
        summary = "实例化 Agent",
        description = "从模板一个事务内完成：配额校验 + owner 解析 + M2M OAuth 应用创建 + " +
            "模板角色指派 + 治理登记行落库；client_secret 一次性返回，此后不可再查"
    )
    fun create(@Valid @RequestBody request: AgentInstantiateReq): AgentInstantiateResp {
        logger.info("实例化 Agent: templateUuid={}, agentCode={}", request.templateUuid, request.agentCode)
        return agentService.instantiate(request)
    }

    /**
     * 更新 Agent 治理元数据
     *
     * PUT /admv1/agents/{id}
     */
    @PutMapping("/{id}")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "Agent管理",
        description = "更新 Agent 治理元数据（display_name/description/agent_code）",
        targetType = "Agent",
        targetId = "#result.id",
        targetName = "#result.agentCode",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordBody = true
    )
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(
        summary = "更新 Agent",
        description = "更新治理元数据（display_name/description/agent_code）；" +
            "agent_code 租户内唯一，撞码返回 30039"
    )
    fun update(
        @Parameter(description = "Agent UUID") @PathVariable("id") id: String,
        @Valid @RequestBody request: AgentUpdateReq
    ): AgentResp {
        logger.info("更新 Agent: uuid={}", id)
        return agentService.update(id, request)
    }

    /**
     * 停用 Agent（ACTIVE|ORPHANED → SUSPENDED，联动吊销 token + 停用底层应用）
     *
     * POST /admv1/agents/{id}/suspend
     */
    @PostMapping("/{id}/suspend")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "Agent管理",
        description = "停用 Agent",
        targetType = "Agent",
        targetId = "#result.id",
        targetName = "#result.agentCode",
        riskLevel = RiskLevelEnum.MEDIUM
    )
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(summary = "停用 Agent", description = "ACTIVE|ORPHANED → SUSPENDED，吊销全部 token 并停用底层应用")
    fun suspend(
        @Parameter(description = "Agent UUID") @PathVariable("id") id: String,
        @RequestBody(required = false) body: Map<String, Any?>? = null
    ): AgentResp {
        logger.info("停用 Agent: uuid={}, reason={}", id, body?.get("reason"))
        return agentService.suspend(id)
    }

    @PostMapping("/{id}/review")
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(summary = "标记数字员工完成周期复审", description = "刷新 last_reviewed_at 复审时间戳")
    fun markReviewed(
        @Parameter(description = "Agent UUID") @PathVariable("id") id: String
    ): AgentResp = agentService.markReviewed(id)

    /**
     * 激活 Agent（SUSPENDED → ACTIVE）
     *
     * POST /admv1/agents/{id}/activate
     */
    @PostMapping("/{id}/activate")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "Agent管理",
        description = "激活 Agent",
        targetType = "Agent",
        targetId = "#result.id",
        targetName = "#result.agentCode",
        riskLevel = RiskLevelEnum.MEDIUM
    )
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(summary = "激活 Agent", description = "SUSPENDED → ACTIVE，恢复底层应用；ORPHANED 须先转移归属")
    fun activate(
        @Parameter(description = "Agent UUID") @PathVariable("id") id: String
    ): AgentResp {
        logger.info("激活 Agent: uuid={}", id)
        return agentService.activate(id)
    }

    /**
     * 退役 Agent（任意非 RETIRED 状态 → RETIRED，终态不可逆）
     *
     * POST /admv1/agents/{id}/retire
     */
    @PostMapping("/{id}/retire")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "Agent管理",
        description = "退役 Agent（终态不可逆）",
        targetType = "Agent",
        targetId = "#result.id",
        targetName = "#result.agentCode",
        riskLevel = RiskLevelEnum.HIGH
    )
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(
        summary = "退役 Agent",
        description = "任意非 RETIRED 状态 → RETIRED（终态）；永久停用底层应用 + 停用 SA membership"
    )
    fun retire(
        @Parameter(description = "Agent UUID") @PathVariable("id") id: String
    ): AgentResp {
        logger.info("退役 Agent: uuid={}", id)
        return agentService.retire(id)
    }

    /**
     * 转移 owner（责任团队/管理人）
     *
     * POST /admv1/agents/{id}/transfer-owner
     */
    @PostMapping("/{id}/transfer-owner")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "Agent管理",
        description = "转移 Agent owner",
        targetType = "Agent",
        targetId = "#result.id",
        targetName = "#result.agentCode",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordBody = true
    )
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(
        summary = "转移 Agent owner",
        description = "写入新的责任团队/管理人；ORPHANED 状态的 Agent 转移归属即复活为 ACTIVE"
    )
    fun transferOwner(
        @Parameter(description = "Agent UUID") @PathVariable("id") id: String,
        @Valid @RequestBody request: AgentTransferOwnerReq
    ): AgentResp {
        logger.info("转移 Agent owner: uuid={}", id)
        return agentService.transferOwner(id, request.ownerTeamUuid, request.ownerUserUuid)
    }

    /**
     * 轮换 Agent 凭据
     *
     * POST /admv1/agents/{id}/rotate-credentials
     */
    @PostMapping("/{id}/rotate-credentials")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "Agent管理",
        description = "轮换 Agent 凭据",
        targetType = "Agent",
        targetId = "#id",
        riskLevel = RiskLevelEnum.HIGH,
        recordBody = true,
        // 响应携带一次性 client_secret（recordResponse 关闭不落审计）；本端点无请求体，
        // 敏感字段列表为纵深防御（含 snake_case 序列化形态），防止未来打开响应记录时泄露
        sensitiveFields = ["password", "secret", "token", "credential", "clientSecret", "client_secret"]
    )
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(
        summary = "轮换 Agent 凭据",
        description = "双密钥重叠轮换窗口（默认 48h 宽限期，旧密钥在窗口内继续可用）；client_secret 一次性返回"
    )
    fun rotateCredentials(
        @Parameter(description = "Agent UUID") @PathVariable("id") id: String,
        @Valid @RequestBody(required = false) request: AgentRotateCredentialsReq? = null
    ): AgentCredentialResp {
        logger.info("轮换 Agent 凭据: uuid={}", id) // 一次性 secret 绝不落日志
        return agentService.rotateCredentials(id, request?.gracePeriodHours)
    }

    /**
     * 调整数字员工自主度分级
     *
     * PUT /admv1/agents/{id}/autonomy
     */
    @PutMapping("/{id}/autonomy")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "Agent管理",
        description = "调整数字员工自主度分级",
        targetType = "Agent",
        targetId = "#result.id",
        targetName = "#result.agentCode",
        riskLevel = RiskLevelEnum.HIGH,
        recordBody = true
    )
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(
        summary = "调整数字员工自主度分级",
        description = "调整自主度等级（L0_READONLY / L1_SUPERVISED / L2_BOUNDED / L3_AUTONOMOUS）"
    )
    fun updateAutonomy(
        @Parameter(description = "Agent UUID") @PathVariable("id") id: String,
        @Valid @RequestBody request: AgentAutonomyUpdateReq
    ): AgentResp {
        logger.info("调整 Agent 自主度: uuid={}, level={}", id, request.autonomyLevel)
        return agentService.updateAutonomy(id, request.autonomyLevel, request.reason)
    }
    /**
     * AI 工具调用轨迹解读（只读，不落库）
     */
    @Operation(
        summary = "AI 工具调用轨迹解读",
        description = "聚合窗口内该 Agent 的 MCP 工具调用审计事实（总数/成功失败/高频工具/最近调用），" +
            "LLM 生成治理摘要与关注项；聚合数字与叙述同屏可互相校验。days 缺省 7，钳制 1-90。" +
            "未配置 uiam.ai.llm 时报 AI_NOT_CONFIGURED"
    )
    @PostMapping("/{uuid}/tool-call-digest")
    @RequiresPermission(value = ["tenant:agent:view"])
    fun toolCallDigest(
        @PathVariable("uuid") uuid: String,
        @RequestBody(required = false) req: AgentToolCallDigestReq?
    ): AgentToolCallDigestResp = toolCallDigestService.digest(uuid, req?.days)
}