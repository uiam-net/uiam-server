package net.uiam.agent.subagent

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.core.context.RequestContext

data class EphemeralSubTokenIntrospectReq(
    @field:NotBlank
    val subToken: String = ""
)

@RestController
@RequestMapping("/v1/agents/sub-tokens")
@Tag(name = "Ephemeral Sub-Agent Tokens", description = "任务态派生子 Agent 短期令牌与按 task_id 级联吊销")
class EphemeralSubAgentController(
    private val subAgentService: EphemeralSubAgentService
) {
    @PostMapping
    @Operation(summary = "签发 Ephemeral Sub-Agent 任务态派生令牌")
    fun issue(@Valid @RequestBody req: EphemeralSubTokenReq): EphemeralSubTokenResp =
        subAgentService.issueSubToken(RequestContext.requireTenantId(), req)

    @PostMapping("/introspect")
    @Operation(summary = "内省 Sub-Agent 派生令牌有效性（请求体传参，避免 JWT 进 URL 与访问日志）")
    fun introspectByBody(@Valid @RequestBody req: EphemeralSubTokenIntrospectReq): EphemeralSubTokenIntrospectResp =
        subAgentService.introspectSubToken(RequestContext.requireTenantId(), req.subToken)

    @Deprecated("请改用 POST /v1/agents/sub-tokens/introspect 避免 JWT 出现在 URL 路径与访问日志中")
    @GetMapping("/{token}/introspect")
    @Operation(summary = "内省 Sub-Agent 派生令牌有效性（兼容旧路径，已废弃）")
    fun introspect(@PathVariable token: String): EphemeralSubTokenIntrospectResp =
        subAgentService.introspectSubToken(RequestContext.requireTenantId(), token)

    @DeleteMapping("/tasks/{taskId}")
    @Operation(summary = "按 task_id 级联吊销全部派生子令牌")
    fun revokeByTask(@PathVariable taskId: String): Map<String, Any> {
        val count = subAgentService.revokeByTaskId(RequestContext.requireTenantId(), taskId)
        return mapOf("task_id" to taskId, "revoked" to true, "revoked_count" to count)
    }
}
