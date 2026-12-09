package net.uiam.connector.core.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.springframework.http.HttpStatus
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.authn.service.IBridgeTicketService
import net.uiam.authn.service.IFlowBackfillService
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.connector.core.domain.entity.SocialIdentityEntity
import net.uiam.connector.core.service.SocialLoginOutcome
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.repository.SpaceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 社交 REDIRECT 回调端点单测（task-6，spec §3.1；task-14 增 flow_token 回填）：
 * - 成功：验 state → completeLogin 链路 → 签发 bridgeToken → 302 `/login?bridge={token}`（仅站内相对路径）；
 * - 无 membership（token null）/ state 无效 / 空间不存在 / 票据服务未装配 →
 *   302 `/login?error=social_callback_failed`（不泄露细节）；
 * - 失败路径绝不签发 bridgeToken；
 * - task-14：带 flow_token 时回填主因子证据、票据携带 continuation、302 追加
 *   `&flow_token=`；会话过期宽松放行；阶段失配按既有失败口径拒绝。
 */
class ConnectorRedirectCallbackControllerTest {

    private val loginService = mock(SocialLoginService::class.java)
    private val spaceRepository = mock(SpaceRepository::class.java)
    private val bridgeTicketService = mock(IBridgeTicketService::class.java)
    private val flowBackfill = mock(IFlowBackfillService::class.java)

    private val controller = ConnectorRedirectCallbackController().apply {
        loginService = this@ConnectorRedirectCallbackControllerTest.loginService
        spaceRepository = this@ConnectorRedirectCallbackControllerTest.spaceRepository
        bridgeTicketService = this@ConnectorRedirectCallbackControllerTest.bridgeTicketService
        flowBackfill = this@ConnectorRedirectCallbackControllerTest.flowBackfill
    }

    @BeforeEach
    fun setUp() {
        `when`(spaceRepository.findSpaceByUuid("space-uuid")).thenReturn(
            SpaceEntity(id = 5L, tenantId = 10L, code = "default", tier = "tenant", mode = "ciam")
        )
    }

    private fun outcome(token: AuthTokenResp?) = SocialLoginOutcome(
        identity = SocialIdentityEntity(
            id = 1L, uuid = "b-uuid", userId = 999L,
            connectorType = "weoa", providerUserId = "oa-openid",
        ),
        membership = MembershipEntity(id = 77L, tenantId = 10L, spaceId = 5L, username = "weoa-oX", identityId = 999L),
        token = token,
        socialUser = SocialUserInfo(providerUserId = "oa-openid"),
    )

    @Test
    fun `成功登录签发 bridgeToken 并 302 到站内 login bridge 路径`() {
        val token = AuthTokenResp(accessToken = "jwt-at", expiresIn = 300L)
        `when`(
            loginService.handleCallback(5L, "weoa", "code-1", "https://host/v1/connectors/weoa/redirect-callback", "state-1")
        ).thenReturn(outcome(token))
        `when`(bridgeTicketService.issue(token)).thenReturn("bridgewt")

        val resp = controller.redirectCallback(
            type = "weoa", spaceId = "space-uuid", code = "code-1", state = "state-1",
            redirectUri = "https://host/v1/connectors/weoa/redirect-callback",
        )

        assertEquals(HttpStatus.FOUND, resp.statusCode, "整页跳转回跳必须 302")
        assertEquals("/login?bridge=bridgewt", resp.headers.location?.toString(), "302 目标固定为站内 /login?bridge=")
        assertTrue(resp.headers.location!!.toString().startsWith("/login?"), "禁止站外/协议相对重定向")
    }

    @Test
    fun `token 为 null（无租户成员关系）时 302 error 路径且不签发票据`() {
        `when`(loginService.handleCallback(5L, "weoa", "code-1", "", "state-1")).thenReturn(outcome(token = null))

        val resp = controller.redirectCallback(
            type = "weoa", spaceId = "space-uuid", code = "code-1", state = "state-1", redirectUri = null,
        )

        assertEquals(HttpStatus.FOUND, resp.statusCode)
        assertEquals("/login?error=social_callback_failed", resp.headers.location?.toString())
        verifyNoInteractions(bridgeTicketService)
    }

    @Test
    fun `state 无效（业务异常）时 302 error 路径且不泄露细节`() {
        `when`(loginService.handleCallback(5L, "weoa", "code-1", "", "bad-state")).thenThrow(
            ProblemException(ErrorCodeEnum.INVALID_PARAMETER.problemCode, "state 参数校验失败")
        )

        val resp = controller.redirectCallback(
            type = "weoa", spaceId = "space-uuid", code = "code-1", state = "bad-state", redirectUri = null,
        )

        assertEquals(HttpStatus.FOUND, resp.statusCode)
        assertEquals("/login?error=social_callback_failed", resp.headers.location?.toString(), "失败统一回固定 error 路径")
        verifyNoInteractions(bridgeTicketService)
    }

    @Test
    fun `空间 uuid 无法解析时 302 error 路径`() {
        `when`(spaceRepository.findSpaceByUuid("unknown")).thenReturn(null)

        val resp = controller.redirectCallback(
            type = "weoa", spaceId = "unknown", code = "code-1", state = "state-1", redirectUri = null,
        )

        assertEquals(HttpStatus.FOUND, resp.statusCode)
        assertEquals("/login?error=social_callback_failed", resp.headers.location?.toString())
        verifyNoInteractions(loginService)
    }

    @Test
    fun `票据服务未装配（非整机装配）时 302 error 路径而非 500`() {
        val token = AuthTokenResp(accessToken = "jwt-at", expiresIn = 300L)
        `when`(loginService.handleCallback(5L, "weoa", "code-1", "", "state-1")).thenReturn(outcome(token))

        val bare = ConnectorRedirectCallbackController().apply {
            loginService = this@ConnectorRedirectCallbackControllerTest.loginService
            spaceRepository = this@ConnectorRedirectCallbackControllerTest.spaceRepository
            bridgeTicketService = null
        }

        val resp = bare.redirectCallback(
            type = "weoa", spaceId = "space-uuid", code = "code-1", state = "state-1", redirectUri = null,
        )

        assertEquals(HttpStatus.FOUND, resp.statusCode)
        assertEquals("/login?error=social_callback_failed", resp.headers.location?.toString())
    }

    // ================================ task-14 flow_token 回填 ================================

    @Test
    fun `带 flow_token 回填主因子 票据携带 continuation 且 302 追加 flow_token`() {
        val token = AuthTokenResp(accessToken = "jwt-at", expiresIn = 300L)
        `when`(loginService.handleCallback(5L, "weoa", "code-1", "", "state-1")).thenReturn(outcome(token))
        val continuation = FlowInstanceResp(flowToken = "ftok-1", state = "PENDING")
        `when`(flowBackfill.recordPrimaryFactorLenient("ftok-1", 77L, 77L)).thenReturn(continuation)
        `when`(bridgeTicketService.issueWithFlow(token, continuation)).thenReturn("bridgewt")

        val resp = controller.redirectCallback(
            type = "weoa", spaceId = "space-uuid", code = "code-1", state = "state-1",
            redirectUri = null, flowToken = "ftok-1",
        )

        // 回填以 membership 内部 id 口径（provider 验证成功、id 在手处）
        verify(flowBackfill).recordPrimaryFactorLenient("ftok-1", 77L, 77L)
        assertEquals(HttpStatus.FOUND, resp.statusCode)
        // 裁决：302 回 /login 时追加 &flow_token=（供托管页调 consume 时回传）
        assertEquals("/login?bridge=bridgewt&flow_token=ftok-1", resp.headers.location?.toString())
    }

    @Test
    fun `不带 flow_token 时回填零交互且 302 不追加参数`() {
        val token = AuthTokenResp(accessToken = "jwt-at", expiresIn = 300L)
        `when`(loginService.handleCallback(5L, "weoa", "code-1", "", "state-1")).thenReturn(outcome(token))
        `when`(bridgeTicketService.issue(token)).thenReturn("bridgewt")

        val resp = controller.redirectCallback(
            type = "weoa", spaceId = "space-uuid", code = "code-1", state = "state-1",
            redirectUri = null, flowToken = null,
        )

        assertEquals("/login?bridge=bridgewt", resp.headers.location?.toString())
        verifyNoInteractions(flowBackfill)
    }

    @Test
    fun `flow 会话过期（宽松口径 null）登录继续 用普通票据但仍回传 flow_token`() {
        val token = AuthTokenResp(accessToken = "jwt-at", expiresIn = 300L)
        `when`(loginService.handleCallback(5L, "weoa", "code-1", "", "state-1")).thenReturn(outcome(token))
        `when`(flowBackfill.recordPrimaryFactorLenient("expired", 77L, 77L)).thenReturn(null)
        `when`(bridgeTicketService.issue(token)).thenReturn("bridgewt")

        val resp = controller.redirectCallback(
            type = "weoa", spaceId = "space-uuid", code = "code-1", state = "state-1",
            redirectUri = null, flowToken = "expired",
        )

        assertEquals(HttpStatus.FOUND, resp.statusCode)
        assertEquals("/login?bridge=bridgewt&flow_token=expired", resp.headers.location?.toString())
        verify(bridgeTicketService).issue(token)
    }

    @Test
    fun `flow 阶段失配传播 按既有失败口径 302 error 且不签发票据`() {
        val token = AuthTokenResp(accessToken = "jwt-at", expiresIn = 300L)
        `when`(loginService.handleCallback(5L, "weoa", "code-1", "", "state-1")).thenReturn(outcome(token))
        `when`(flowBackfill.recordPrimaryFactorLenient("bad", 77L, 77L)).thenThrow(
            ProblemException(ErrorCodeEnum.FLOW_STAGE_INVALID.problemCode, "提交与当前步骤不符")
        )

        val resp = controller.redirectCallback(
            type = "weoa", spaceId = "space-uuid", code = "code-1", state = "state-1",
            redirectUri = null, flowToken = "bad",
        )

        assertEquals("/login?error=social_callback_failed", resp.headers.location?.toString(), "用户需看到拒绝")
        verifyNoInteractions(bridgeTicketService)
    }
}
