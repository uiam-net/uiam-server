package net.uiam.agent.decision

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

/**
 * Programmatic PDP REST 端点（POST /v1/authz/decisions，Batch 2B）。
 *
 * 与面向 Higress/Envoy 网关 `ext_authz` 的 `POST /v1/decisions` 双轨并存：
 * 本端点面向应用编排器（如 外部编排平台）与 SDK，以标准 snake_case REST JSON
 * 返回结构化 5 态裁决（HTTP 200），不再强绑定 Envoy 头或静态 `agent_tools` 注册。
 *
 * Execution Mandate 支持双通道（Task 9）：body `mandate_token` 优先，缺席时兜底
 * 读取 `X-Uiam-Mandate-Token` 请求头（HITL 回流场景便于编排器原样转发）。
 */
@RestController
@RequestMapping("/v1/authz/decisions")
@Tag(name = "Programmatic Agent PDP", description = "面向应用编排器与 SDK 的统一分层策略决策端点")
class ProgrammaticDecisionController(
    private val decisionService: ProgrammaticDecisionService
) {

    @PostMapping
    @Operation(summary = "执行统一分层策略决策（返回 5 态 Remediation Protocol）")
    fun decide(
        @Valid @RequestBody req: ProgrammaticDecisionReq,
        @RequestHeader(name = "X-Uiam-Mandate-Token", required = false) mandateTokenHeader: String?
    ): ProgrammaticDecisionResp {
        val effectiveReq = if (req.mandateToken.isNullOrBlank() && !mandateTokenHeader.isNullOrBlank()) {
            req.copy(mandateToken = mandateTokenHeader.trim())
        } else {
            req
        }
        return decisionService.decide(effectiveReq)
    }
}
