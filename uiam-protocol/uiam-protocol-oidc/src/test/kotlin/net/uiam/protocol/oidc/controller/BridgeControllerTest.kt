package net.uiam.protocol.oidc.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.http.HttpStatus
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.authn.service.IBridgeTicketService
import net.uiam.core.exception.UiamProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tech.zhenbei.unilibs.rest.problem.ProblemRegistry
import net.uiam.authn.service.IBridgeTicketService.BridgeTicketContent

/**
 * Bridge 一次性票据消费端点单测（task-6，spec §3.1；task-14 增 flow_token）：
 * - 有效票据 → AuthTokenResp（托管页以它换取登录态）；
 * - 二次消费（服务端一次性语义返回 null）→ 业务异常 401，不泄露细节；
 * - 空白票据 → 业务异常 401；
 * - task-14：请求带 flow_token 且票据携带社交回调回填的 continuation → 响应挂
 *   flow 字段；终审 C2：置空判定改按**票据内容**（continuation PENDING/DENIED 即置空），
 *   与客户端是否回传 flow_token 无关；flow=null 票据走原路径（向后兼容）。
 */
class BridgeControllerTest {

    // R6：problem 码表注册（模块单测无 Spring 装配，幂等注册保证 statusForCode 可用）
    companion object {
        init {
            UiamProblemCodes.registerAll()
        }
    }

    private val bridgeTicketService = mock(IBridgeTicketService::class.java)
    private val controller = BridgeController(bridgeTicketService)

    private fun token(jwt: String) = AuthTokenResp(accessToken = jwt, expiresIn = 300L)

    @BeforeEach
    fun setUp() {
        `when`(bridgeTicketService.consumeWithFlow("valid-bridge-token"))
            .thenReturn(BridgeTicketContent(token = token("jwt-at")))
        `when`(bridgeTicketService.consumeWithFlow("flow-bridge-token")).thenReturn(
            BridgeTicketContent(token = token("jwt-at"), flow = FlowInstanceResp(flowToken = "ftok-1", state = "PENDING"))
        )
        `when`(bridgeTicketService.consumeWithFlow("used-bridge-token")).thenReturn(null)
        `when`(bridgeTicketService.consumeWithFlow("")).thenReturn(null)
    }

    @Test
    fun `有效票据返回 AuthTokenResp`() {
        val out = controller.consume(BridgeController.BridgeConsumeReq(bridgeToken = "valid-bridge-token"))

        assertEquals(token("jwt-at"), out, "consume 必须原样返回托管页可用的登录 token")
        assertNull(out.flow, "无 flow_token 请求时响应不挂 flow（旧形状）")
    }

    @Test
    fun `二次消费返回 null 时抛 401 业务异常（一次性语义）`() {
        val ex = try {
            controller.consume(BridgeController.BridgeConsumeReq(bridgeToken = "used-bridge-token"))
            throw AssertionError("expected ProblemException")
        } catch (e: ProblemException) {
            e
        }
        assertEquals(401, ProblemRegistry.statusForCode(ex.code), "无效/已消费票据必须是 401")
        assertTrue(!ex.message.isNullOrBlank())
    }

    @Test
    fun `空白票据同样按无效处理`() {
        val ex = try {
            controller.consume(BridgeController.BridgeConsumeReq(bridgeToken = ""))
            throw AssertionError("expected ProblemException")
        } catch (e: ProblemException) {
            e
        }
        assertEquals(401, ProblemRegistry.statusForCode(ex.code))
    }

    @Test
    fun `同一票据连续两次 consume 第二次 401（真实行为断言消费即失效）`() {
        // 模拟服务端一次性语义：首 consumption 返回 token，之后恒 null
        `when`(bridgeTicketService.consumeWithFlow("one-shot"))
            .thenReturn(BridgeTicketContent(token = token("jwt-at")), null)

        val first = controller.consume(BridgeController.BridgeConsumeReq(bridgeToken = "one-shot"))
        assertEquals(token("jwt-at"), first, "首次消费返回 token")

        val ex = try {
            controller.consume(BridgeController.BridgeConsumeReq(bridgeToken = "one-shot"))
            throw AssertionError("expected ProblemException")
        } catch (e: ProblemException) {
            e
        }
        assertEquals(401, ProblemRegistry.statusForCode(ex.code), "第二次消费必须 401（controller 不缓存不重放）")
    }

    // ================================ task-14 flow_token 回传 ================================

    @Test
    fun `带 flow_token 且 continuation 为 PENDING 时 access_token 置空`() {
        val out = controller.consume(
            BridgeController.BridgeConsumeReq(bridgeToken = "flow-bridge-token", flowToken = "ftok-1")
        )

        assertNotNull(out.flow, "带 flow_token 请求时必须挂回填 continuation")
        assertEquals("PENDING", out.flow?.state)
        // H1（修复轮 1）：flow 契约下登录未完成（补 MFA）→ 凭证材料置空
        //（置空契约：accessToken=""（AuthTokenResp.accessToken 非空 String，保型置空）；
        //  refreshToken=null——否则 refresh 可换出新 access_token 绕过 MFA）
        assertEquals("", out.accessToken, "PENDING continuation 时 access_token 必须置空")
        assertNull(out.refreshToken, "refresh_token 必须一并置空（防 refresh 换新绕过 MFA）")
    }

    @Test
    fun `带 flow_token 且 continuation 为 DENIED 时置空并携带拒绝原因`() {
        `when`(bridgeTicketService.consumeWithFlow("denied-bridge-token")).thenReturn(
            BridgeTicketContent(
                token = token("jwt-at"),
                flow = FlowInstanceResp(flowToken = "ftok-2", state = "DENIED", denialReason = "策略拒绝: 测试-拒绝门"),
            )
        )

        val out = controller.consume(
            BridgeController.BridgeConsumeReq(bridgeToken = "denied-bridge-token", flowToken = "ftok-2")
        )

        // M1（修复轮 1）：DENIED 同属"登录未完成"，凭证材料置空 + 拒绝原因随 flow 字段可见
        assertEquals("", out.accessToken)
        assertNull(out.refreshToken)
        assertEquals("DENIED", out.flow?.state)
        assertEquals("策略拒绝: 测试-拒绝门", out.flow?.denialReason)
    }

    @Test
    fun `不带 flow_token 时票据携带 PENDING continuation 也强制置空（终审 C2）`() {
        // 终审 C2：置空判定改按票据内容（content.flow.blocksLegacyLoginToken()），
        // 与客户端是否回传 flow_token 无关——否则任何读到 302 URL（60s 窗口）的人
        // 直接 consume 不带 flow_token 即可拿完整 access_token 绕过 MFA 补验
        val out = controller.consume(BridgeController.BridgeConsumeReq(bridgeToken = "flow-bridge-token"))

        assertEquals("", out.accessToken, "PENDING continuation 时 access_token 必须置空（无论是否回传 flow_token）")
        assertNull(out.refreshToken, "refresh_token 必须一并置空（防 refresh 换新绕过 MFA）")
        assertNotNull(out.flow, "票据携带的 continuation 随响应透出")
        assertEquals("PENDING", out.flow?.state)
    }

    @Test
    fun `不带 flow_token 时票据携带 COMPLETED continuation 保持凭证不置空`() {
        // COMPLETED = 登录已完成（无需补验），置空契约只覆盖 PENDING/DENIED；
        // flow 字段照旧透出（内容判定，与回传无关）
        `when`(bridgeTicketService.consumeWithFlow("completed-bridge-token")).thenReturn(
            BridgeTicketContent(
                token = token("jwt-at"),
                flow = FlowInstanceResp(flowToken = "ftok-3", state = "COMPLETED"),
            )
        )

        val out = controller.consume(BridgeController.BridgeConsumeReq(bridgeToken = "completed-bridge-token"))

        assertEquals("jwt-at", out.accessToken, "COMPLETED continuation 凭证材料保留")
        assertEquals("COMPLETED", out.flow?.state)
    }
}
