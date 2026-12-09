package net.uiam.authn.flow.controller

import jakarta.servlet.http.HttpServletRequest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.security.access.prepost.PreAuthorize
import net.uiam.authn.flow.domain.req.FlowInstanceCreateReq
import net.uiam.authn.flow.domain.req.StageExecuteReq
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.authn.flow.engine.FlowEngine
import net.uiam.authn.support.FlowCreationRateLimiter
import kotlin.reflect.full.findAnnotation
import kotlin.reflect.full.memberFunctions

/**
 * FlowInstanceController 测试（task-11，spec §6.2 执行面）：
 *
 * 三个端点对 [FlowEngine] 的委托正确性（返回透传）+ 匿名面守卫——
 * 执行面是登录页未认证调用的匿名可访问面，端点方法**禁止**出现
 * `@PreAuthorize` / `@RequiresPermission`（方法级鉴权会把匿名请求挡在 403，
 * 纵深防线由引擎自身的会话/防爆破语义承担）；创建端点的 IP 限流行为
 * 见 [FlowInstanceRateLimitTest]（终审 I4）。
 */
class FlowInstanceControllerTest {

    private val engine = mock(FlowEngine::class.java)
    private val creationRateLimiter = mock(FlowCreationRateLimiter::class.java)
    private val controller = FlowInstanceController(engine, creationRateLimiter)
    private val httpRequest = mock(HttpServletRequest::class.java)

    @Test
    fun `start delegates to engine`() {
        val req = FlowInstanceCreateReq(clientId = "web")
        `when`(engine.start(req)).thenReturn(FlowInstanceResp(flowToken = "t"))
        assertEquals("t", controller.start(req, httpRequest).flowToken)
    }

    @Test
    fun `load delegates to engine`() {
        `when`(engine.load("t")).thenReturn(FlowInstanceResp(flowToken = "t", state = "PENDING"))
        val resp = controller.load("t")
        assertEquals("t", resp.flowToken)
        assertEquals("PENDING", resp.state)
    }

    @Test
    fun `execute delegates to engine`() {
        val req = StageExecuteReq(identifier = "alice", password = "pass")
        `when`(engine.executeStage("t", "b", req)).thenReturn(
            FlowInstanceResp(flowToken = "t", state = "COMPLETED")
        )
        val resp = controller.executeStage("t", "b", req)
        assertEquals("t", resp.flowToken)
        assertEquals("COMPLETED", resp.state)
    }

    @Test
    fun `endpoints carry no method level authorization annotations`() {
        val guarded = FlowInstanceController::class.memberFunctions
            .filter { it.annotations.any { a -> a is PreAuthorize } }
        assertTrue(guarded.isEmpty(), "执行面端点禁止 @PreAuthorize（匿名可达面）: ${guarded.map { it.name }}")
    }
}
