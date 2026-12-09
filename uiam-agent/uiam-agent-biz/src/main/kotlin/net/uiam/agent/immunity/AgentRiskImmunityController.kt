package net.uiam.agent.immunity

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.RequestContext

@RestController
@RequestMapping("/admv1/agents")
@Tag(name = "Agent Risk Immunity", description = "数字员工分级自动降级/熔断免疫与最小权限收敛建议")
class AgentRiskImmunityController(
    private val immunityService: AgentRiskImmunityService
) {
    @PostMapping("/{id}/risk-intervene")
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(summary = "触发确定性分级风险干预（中风险降级自主度 / 高危熔断并推 CAEP）")
    fun intervene(
        @PathVariable id: String,
        @Valid @RequestBody req: AgentRiskInterventionReq
    ): AgentRiskInterventionResp =
        immunityService.intervene(RequestContext.requireTenantId(), id, req)

    @GetMapping("/{id}/least-privilege-recommendations")
    @RequiresPermission(value = ["tenant:agent:view"])
    @Operation(summary = "获取数字员工最小权限收敛建议")
    fun recommendations(@PathVariable id: String): AgentLeastPrivilegeResp =
        immunityService.recommendLeastPrivilege(RequestContext.requireTenantId(), id)
}
