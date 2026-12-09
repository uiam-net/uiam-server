package net.uiam.connector.core.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.eq
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.service.IFlowBackfillService
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.connector.core.domain.entity.SocialIdentityEntity
import net.uiam.connector.core.domain.req.ConnectorCallbackReq
import net.uiam.connector.core.service.SocialLoginOutcome
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository

/**
 * 社交 EMBEDDED 回调端点 flow_token 回填单测（task-14，spec §6.3）：
 * - 带 flow_token：登录成功后回填主因子证据，响应 flow 字段挂 continuation，
 *   旧字段（userId/token/openid/union_id）照旧填充（SDK 兼容）；
 * - 不带 flow_token：现语义零变化，回填服务零交互；
 * - flow 会话过期（宽松口径 null）：不中断登录、flow 为 null；
 * - 无 membership / 回填服务未装配：跳过回填，不影响原响应。
 */
class ConnectorCallbackFlowBackfillTest {

    private val loginService = mock(SocialLoginService::class.java)
    private val spaceRepository = mock(SpaceRepository::class.java)
    private val identityRepository = mock(IdentityRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val flowBackfill = mock(IFlowBackfillService::class.java)

    private val controller = ConnectorController().apply {
        loginService = this@ConnectorCallbackFlowBackfillTest.loginService
        spaceRepository = this@ConnectorCallbackFlowBackfillTest.spaceRepository
        identityRepository = this@ConnectorCallbackFlowBackfillTest.identityRepository
        tenantRepository = this@ConnectorCallbackFlowBackfillTest.tenantRepository
        flowBackfill = this@ConnectorCallbackFlowBackfillTest.flowBackfill
    }

    private val socialToken = AuthTokenResp(accessToken = "social-jwt", expiresIn = 300L)

    private fun outcome(membershipId: Long? = 77L) = SocialLoginOutcome(
        identity = SocialIdentityEntity(
            id = 1L, uuid = "b-uuid", userId = 999L,
            connectorType = "weoa", providerUserId = "oa-openid",
        ),
        membership = membershipId?.let { MembershipEntity(id = it, tenantId = 10L, spaceId = 5L, username = "weoa-oX") },
        // 与真实管道一致：无 membership 即无 token
        token = if (membershipId == null) null else socialToken,
        socialUser = SocialUserInfo(providerUserId = "oa-openid"),
    )

    private fun stubCallback() {
        `when`(spaceRepository.findSpaceByUuid("space-uuid")).thenReturn(
            net.uiam.core.domain.entity.SpaceEntity(
                id = 5L, tenantId = 10L, code = "default", tier = "tenant", mode = "ciam"
            )
        )
        `when`(loginService.handleCallback(5L, "weoa", "code-1", "https://host/cb", "state-1")).thenReturn(outcome())
    }

    @Test
    fun `带 flow_token 回填主因子 continuation 为 PENDING 时旧字段登录 token 置空`() {
        stubCallback()
        val continuation = FlowInstanceResp(flowToken = "ftok-1", state = "PENDING")
        `when`(flowBackfill.recordPrimaryFactorLenient(eq("ftok-1") ?: "ftok-1", anyLong(), anyLong()))
            .thenReturn(continuation)

        val resp = controller.callback(
            type = "weoa",
            spaceId = "space-uuid",
            req = ConnectorCallbackReq(
                code = "code-1", redirectUri = "https://host/cb", state = "state-1", flowToken = "ftok-1",
            ),
        )

        // 回填以 membership 内部 id 口径（登录面 user id）
        verify(flowBackfill).recordPrimaryFactorLenient("ftok-1", 77L, 77L)
        // H1（修复轮 1）：flow 契约下登录未完成（需补 MFA）→ 旧字段登录 token 置空
        assertNull(resp.token, "PENDING continuation 时旧字段 token 必须置空（服务端硬强制，页面切 MFA 面板）")
        assertEquals("b-uuid", resp.userId)
        assertEquals("oa-openid", resp.openid)
        assertNotNull(resp.flow, "带 flow_token 时必须挂 flow continuation")
        assertEquals("PENDING", resp.flow?.state)
        assertNull(resp.flow?.result, "回填 continuation 不重复下发 token")
    }

    @Test
    fun `回填 DENIED 时旧字段登录 token 置空且 flow 携带拒绝原因`() {
        stubCallback()
        `when`(flowBackfill.recordPrimaryFactorLenient(eq("ftok-denied") ?: "ftok-denied", anyLong(), anyLong()))
            .thenReturn(
                FlowInstanceResp(flowToken = "ftok-denied", state = "DENIED", denialReason = "策略拒绝: 测试-拒绝门")
            )

        val resp = controller.callback(
            type = "weoa",
            spaceId = "space-uuid",
            req = ConnectorCallbackReq(
                code = "code-1", redirectUri = "https://host/cb", state = "state-1", flowToken = "ftok-denied",
            ),
        )

        // M1（修复轮 1）：DENIED 同属"登录未完成"，token 置空 + 拒绝原因随 flow 字段可见
        assertNull(resp.token, "DENIED 时旧字段 token 必须置空")
        assertEquals("DENIED", resp.flow?.state)
        assertEquals("策略拒绝: 测试-拒绝门", resp.flow?.denialReason)
    }

    @Test
    fun `不带 flow_token 走原路径零变化`() {
        stubCallback()

        val resp = controller.callback(
            type = "weoa",
            spaceId = "space-uuid",
            req = ConnectorCallbackReq(code = "code-1", redirectUri = "https://host/cb", state = "state-1"),
        )

        assertEquals(socialToken, resp.token)
        assertNull(resp.flow, "无 flow_token 时 flow 恒为 null（旧行为）")
        verifyNoInteractions(flowBackfill)
    }

    @Test
    fun `flow 会话过期（宽松口径 null）登录继续且 flow 为空`() {
        stubCallback()
        `when`(flowBackfill.recordPrimaryFactorLenient(eq("expired") ?: "expired", anyLong(), anyLong())).thenReturn(null)

        val resp = controller.callback(
            type = "weoa",
            spaceId = "space-uuid",
            req = ConnectorCallbackReq(
                code = "code-1", redirectUri = "https://host/cb", state = "state-1", flowToken = "expired",
            ),
        )

        assertEquals(socialToken, resp.token, "flow 会话过期不得中断已成功的社交登录")
        assertNull(resp.flow)
    }

    @Test
    fun `无 membership 时跳过回填不影响原响应`() {
        `when`(spaceRepository.findSpaceByUuid("space-uuid")).thenReturn(
            net.uiam.core.domain.entity.SpaceEntity(
                id = 5L, tenantId = 10L, code = "default", tier = "tenant", mode = "ciam"
            )
        )
        `when`(loginService.handleCallback(5L, "weoa", "code-1", "https://host/cb", "state-1"))
            .thenReturn(outcome(membershipId = null))

        val resp = controller.callback(
            type = "weoa",
            spaceId = "space-uuid",
            req = ConnectorCallbackReq(
                code = "code-1", redirectUri = "https://host/cb", state = "state-1", flowToken = "ftok-1",
            ),
        )

        assertNull(resp.token)
        assertNull(resp.flow, "无成员关系（无回填身份锚点）时不得回填")
        verifyNoInteractions(flowBackfill)
    }

    @Test
    fun `回填服务未装配（非整机装配）时跳过回填`() {
        stubCallback()
        val bare = ConnectorController().apply {
            loginService = this@ConnectorCallbackFlowBackfillTest.loginService
            spaceRepository = this@ConnectorCallbackFlowBackfillTest.spaceRepository
            identityRepository = this@ConnectorCallbackFlowBackfillTest.identityRepository
            tenantRepository = this@ConnectorCallbackFlowBackfillTest.tenantRepository
        }

        val resp = bare.callback(
            type = "weoa",
            spaceId = "space-uuid",
            req = ConnectorCallbackReq(
                code = "code-1", redirectUri = "https://host/cb", state = "state-1", flowToken = "ftok-1",
            ),
        )

        assertEquals(socialToken, resp.token)
        assertNull(resp.flow)
    }
}
