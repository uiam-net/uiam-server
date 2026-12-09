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
import net.uiam.agent.domain.req.RegisterAgentIdentityReq
import net.uiam.agent.domain.req.UpdateAgentIdentityReq
import net.uiam.agent.domain.resp.AgentIdentityResp
import net.uiam.agent.service.IAgentIdentityService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests

/**
 * 管理端 - 智能体身份码（AIC）登记 Controller
 *
 * 提供 GB/Z 185.2 智能体身份码的登记、查询、元数据维护与
 * 生命周期操作（锁定 / 解锁 / 注销，对齐 GB/Z 185.3 账户语义）。
 *
 * 路径前缀：/admv1/agent-identities
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
@Tag(name = "🪪 智能体身份码登记", description = "AIC（GB/Z 185.2）登记、查询与生命周期管理")
@Deprecated("迁移到 /admv1/agents（P6）；本控制器仅保留兼容，语义不再演进")
@RestController
@RequestMapping("/admv1/agent-identities")
class AgentIdentityController(
    private val agentIdentityService: IAgentIdentityService
) {

    private val logger = LoggerFactory.getLogger(AgentIdentityController::class.java)

    /**
     * 分页查询 AIC 登记
     *
     * 标准参数：q(关键词)/filter(RSQL)/sort/page/size
     *
     * @deprecated 迁移到 /admv1/agents（P6），本端点语义不变仅保留兼容
     */
    @GetMapping
    @Deprecated("迁移到 /admv1/agents（P6）", ReplaceWith("GET /admv1/agents"))
    @Operation(summary = "分页查询 AIC 登记", description = "分页查询当前租户的智能体身份码登记")
    fun page(
        @Parameter(description = "关键词（AIC/签发方）") @RequestParam(required = false) q: String?,
        @Parameter(description = "RSQL 过滤（AND 子集）") @RequestParam(required = false) filter: String?,
        @Parameter(description = "排序，如 aic,-created_at") @RequestParam(required = false) sort: String?,
        @Parameter(description = "页码（1-based）") @RequestParam(required = false) page: Long?,
        @Parameter(description = "每页大小") @RequestParam(required = false) size: Long?
    ): PageResult<AgentIdentityResp> {
        return agentIdentityService.pageByFilter(
            filter = filter,
            q = q,
            sort = sort,
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size)
        )
    }

    /**
     * 查询登记详情
     *
     * GET /admv1/agent-identities/{id}
     *
     * @deprecated 迁移到 /admv1/agents（P6），本端点语义不变仅保留兼容
     */
    @GetMapping("/{id}")
    @Deprecated("迁移到 /admv1/agents（P6）", ReplaceWith("GET /admv1/agents/{uuid}"))
    @Operation(summary = "查询登记详情", description = "根据登记 UUID 查询详细信息")
    fun get(
        @Parameter(description = "登记 UUID") @PathVariable("id") id: String
    ): AgentIdentityResp {
        return agentIdentityService.getByUuid(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "AIC 登记不存在: $id")
    }

    /**
     * 按 AIC 精确查询
     *
     * GET /admv1/agent-identities/aic/{aic}
     *
     * @deprecated 迁移到 /admv1/agents（P6），本端点语义不变仅保留兼容
     */
    @GetMapping("/aic/{aic}")
    @Deprecated("迁移到 /admv1/agents（P6）", ReplaceWith("GET /admv1/agents?filter=agent_code==<code>"))
    @Operation(summary = "按 AIC 查询", description = "按智能体身份码（外部自然键）精确查询")
    fun getByAic(
        @Parameter(description = "智能体身份码") @PathVariable("aic") aic: String
    ): AgentIdentityResp {
        return agentIdentityService.getByAic(aic)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "AIC 未登记: $aic")
    }

    /**
     * 登记 AIC（M1 手工模式）
     *
     * POST /admv1/agent-identities
     *
     * @deprecated 迁移到 /admv1/agents（P6），本端点语义不变仅保留兼容
     */
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["tenant:agent_identity:create"])
    @Deprecated("迁移到 /admv1/agents（P6）", ReplaceWith("POST /admv1/agents"))
    @Operation(summary = "登记 AIC", description = "录入在外部注册服务方（ARSP）申领到的智能体身份码")
    fun register(@Valid @RequestBody request: RegisterAgentIdentityReq): AgentIdentityResp {
        logger.info("登记 AIC: aic={}, applicationId={}", request.aic, request.applicationId)
        return agentIdentityService.register(request)
    }

    /**
     * 更新登记元数据
     *
     * PUT /admv1/agent-identities/{id}
     *
     * @deprecated 迁移到 /admv1/agents（P6），本端点语义不变仅保留兼容
     */
    @PutMapping("/{id}")
    @RequiresPermission(value = ["tenant:agent_identity:update"])
    @Deprecated("迁移到 /admv1/agents（P6）", ReplaceWith("PUT /admv1/agents/{uuid}"))
    @Operation(summary = "更新登记元数据", description = "更新签发方、本体 AIC、CAI 证书引用（绑定关系不可变）")
    fun update(
        @Parameter(description = "登记 UUID") @PathVariable("id") id: String,
        @Valid @RequestBody request: UpdateAgentIdentityReq
    ): AgentIdentityResp {
        logger.info("更新 AIC 登记: uuid={}", id)
        return agentIdentityService.update(id, request)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "AIC 登记不存在: $id")
    }

    /**
     * 锁定（GB/Z 185.3 账户锁定）
     *
     * POST /admv1/agent-identities/{id}/suspend
     *
     * @deprecated 迁移到 /admv1/agents（P6），本端点语义不变仅保留兼容
     */
    @PostMapping("/{id}/suspend")
    @RequiresPermission(value = ["tenant:agent_identity:update"])
    @Deprecated("迁移到 /admv1/agents（P6）", ReplaceWith("POST /admv1/agents/{uuid}/suspend"))
    @Operation(summary = "锁定", description = "AIC 状态 → SUSPENDED")
    fun suspend(
        @Parameter(description = "登记 UUID") @PathVariable("id") id: String
    ): AgentIdentityResp {
        return agentIdentityService.suspend(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "AIC 登记不存在: $id")
    }

    /**
     * 解锁（GB/Z 185.3 账户解锁）
     *
     * POST /admv1/agent-identities/{id}/resume
     *
     * @deprecated 迁移到 /admv1/agents（P6），本端点语义不变仅保留兼容
     */
    @PostMapping("/{id}/resume")
    @RequiresPermission(value = ["tenant:agent_identity:update"])
    @Deprecated("迁移到 /admv1/agents（P6）", ReplaceWith("POST /admv1/agents/{uuid}/activate"))
    @Operation(summary = "解锁", description = "AIC 状态 SUSPENDED → REGISTERED")
    fun resume(
        @Parameter(description = "登记 UUID") @PathVariable("id") id: String
    ): AgentIdentityResp {
        return agentIdentityService.resume(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "AIC 登记不存在: $id")
    }

    /**
     * 注销（GB/Z 185.3 账户注销，终态）
     *
     * POST /admv1/agent-identities/{id}/revoke
     *
     * @deprecated 迁移到 /admv1/agents（P6），本端点语义不变仅保留兼容
     */
    @PostMapping("/{id}/revoke")
    @RequiresPermission(value = ["tenant:agent_identity:update"])
    @Deprecated("迁移到 /admv1/agents（P6）", ReplaceWith("POST /admv1/agents/{uuid}/retire"))
    @Operation(summary = "注销", description = "AIC 状态 → REVOKED（终态）")
    fun revoke(
        @Parameter(description = "登记 UUID") @PathVariable("id") id: String
    ): AgentIdentityResp {
        return agentIdentityService.revoke(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "AIC 登记不存在: $id")
    }

    /**
     * 删除登记
     *
     * DELETE /admv1/agent-identities/{id}
     *
     * @deprecated 迁移到 /admv1/agents（P6），本端点语义不变仅保留兼容
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["tenant:agent_identity:delete"])
    @Deprecated("迁移到 /admv1/agents（P6）", ReplaceWith("POST /admv1/agents/{uuid}/retire"))
    @Operation(summary = "删除登记", description = "软删除登记行（同 AIC 可再次登记，走复活语义）")
    fun delete(@Parameter(description = "登记 UUID") @PathVariable("id") id: String) {
        logger.info("删除 AIC 登记: uuid={}", id)
        val deleted = agentIdentityService.delete(id)
        if (!deleted) {
            throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "AIC 登记不存在或删除失败: $id")
        }
    }
}
