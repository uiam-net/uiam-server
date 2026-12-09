package net.uiam.authn.flow.controller

import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.flow.domain.req.FlowInstanceCreateReq
import net.uiam.authn.flow.domain.req.StageExecuteReq
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.authn.flow.engine.FlowEngine
import net.uiam.authn.support.FlowCreationRateLimiter

/**
 * 认证 flow 执行面端点（task-11，spec §6.2 `/v1/authn/flow-instances`）
 *
 * 登录页（无 JWT）驱动的匿名可访问面：编排逻辑全部在 [FlowEngine]
 * （task-10），控制器零业务、纯委托透传。方法级鉴权（@PreAuthorize /
 * @RequiresPermission）**禁止**添加——匿名请求会被 403 挡在门外；
 * 安全放行见 SecurityConfig permitAll 段（/v1/authn/flow-instances 前缀通配）。
 *
 * 终审 I4：创建端点（唯一匿名状态写入入口）挂 IP 限流（[FlowCreationRateLimiter]，
 * 默认 30/min/IP，超限 429）——限流先于引擎，超限请求不产生会话写入；
 * 识别爆破另有 identifier 级 tracker（引擎内），两层语义并存。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Tag(name = "🔐 认证流程")
@RestController("flowInstanceController")
@RequestMapping("/v1/authn/flow-instances")
open class FlowInstanceController(
    private val engine: FlowEngine,
    private val creationRateLimiter: FlowCreationRateLimiter,
) {

    /** 创建认证会话：IP 限流 → flow 解析 → 策略评估 → 返回首步（PENDING） */
    @PostMapping
    fun start(@RequestBody req: FlowInstanceCreateReq, httpRequest: HttpServletRequest): FlowInstanceResp {
        creationRateLimiter.checkCreation(httpRequest)
        return engine.start(req)
    }

    /** 断点续登：刷新页面 / 回跳后恢复当前步骤（已完成会话返回 COMPLETED） */
    @GetMapping("/{flowToken}")
    fun load(@PathVariable flowToken: String): FlowInstanceResp = engine.load(flowToken)

    /** 执行当前 stage：验密 / 验码 / 候选确认，推进或完成（token 一次性下发） */
    @PostMapping("/{flowToken}/stages/{bindingUuid}")
    fun executeStage(
        @PathVariable flowToken: String,
        @PathVariable bindingUuid: String,
        @RequestBody req: StageExecuteReq,
    ): FlowInstanceResp = engine.executeStage(flowToken, bindingUuid, req)
}
