package net.uiam.authn.flow.stage

import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.http.HttpStatus
import net.uiam.authn.domain.enums.MfaTypeEnum
import net.uiam.authn.domain.resp.MfaVerifyResp
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.enums.AuthnEvidenceEnum
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.domain.req.StageExecuteReq
import net.uiam.authn.flow.store.FlowSessionState
import net.uiam.authn.flow.store.TenantCandidate
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.impl.CrossTenantCredentialDiscovery
import net.uiam.connector.core.api.LoginMode
import net.uiam.connector.core.service.AuthorizationInfo
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.TenantResp
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 4 类认证 stage 执行器单测（task-9，纯 Mockito，无 Spring 上下文）。
 *
 * 断言口径：
 * - 执行器只产出 [StageExecutionResult]（证据 / 识别 id / 候选 / launch），不改会话状态——
 *   证据写入与 binding 推进是引擎（task-10）职责；
 * - 业务失败全部走 throwError（UniBusinessException），按错误码断言。
 */
class StageExecutorsTest {

    // ---------- 测试实体辅助 ----------

    private fun tenantResp(internalId: Long, code: String) = TenantResp(
        internalId = internalId,
        code = code,
        name = code.replaceFirstChar { it.uppercase() },
        status = 1,
    )

    private fun membershipEntity(id: Long, identityId: Long) = MembershipEntity(
        id = id,
        identityId = identityId,
        status = 1,
    )

    /** 默认会话：含 acme/globex 两条租户候选、空间上下文 42（社交 launch 用） */
    private fun state(
        identifiedUserInternalId: Long? = null,
        tenantCandidates: List<TenantCandidate> = listOf(
            TenantCandidate("acme", "Acme", 77L),
            TenantCandidate("globex", "Globex", 88L),
        ),
    ) = FlowSessionState(
        flowToken = "flow-token",
        flowInternalId = 1L,
        flowSlug = "default-authentication",
        designation = "AUTHENTICATION",
        tenantInternalId = null, tenantCode = null, tenantName = null, spaceInternalId = 42L,
        appClientId = "client", appUuid = "app-uuid",
        clientIp = "10.0.0.1", userAgent = "ua",
        currentBindingUuid = "b1",
        identifiedUserInternalId = identifiedUserInternalId,
        tenantCandidates = tenantCandidates,
        hardExpiresAt = Instant.parse("2026-09-19T23:59:59Z"),
    )

    private fun stage(type: StageTypeEnum) = AuthnStageEntity(name = type.name, stageType = type.name)

    private fun req(
        identifier: String? = null,
        password: String? = null,
        tenantCode: String? = null,
        code: String? = null,
        method: String? = null,
    ) = StageExecuteReq(
        identifier = identifier, password = password, tenantCode = tenantCode,
        code = code, method = method,
    )

    // ---------- IDENTIFICATION ----------

    @Test
    fun `identification single verified candidate emits password evidence`() {
        val discovery = mock(CrossTenantCredentialDiscovery::class.java)
        `when`(discovery.discover("alice", "pw")).thenReturn(
            CrossTenantCredentialDiscovery.DiscoveryResult(
                verified = listOf(tenantResp(1L, "acme") to membershipEntity(77L, 7L)),
                foundAnyMembership = true,
            )
        )
        val executor = IdentificationStageExecutor(discovery)
        val result = executor.execute(
            state(tenantCandidates = emptyList()),
            stage(StageTypeEnum.IDENTIFICATION),
            req(identifier = "alice", password = "pw"),
        )
        assertEquals(setOf(AuthnEvidenceEnum.PASSWORD_PASSED), result.evidence)
        assertEquals(77L, result.identifiedMembershipInternalId)
        assertEquals(77L, result.identifiedUserInternalId)
        assertTrue(result.tenantCandidates.isEmpty())
        assertNull(result.launch)
    }

    @Test
    fun `identification multi verified candidates returns candidates without evidence`() {
        val discovery = mock(CrossTenantCredentialDiscovery::class.java)
        `when`(discovery.discover("alice", "pw")).thenReturn(
            CrossTenantCredentialDiscovery.DiscoveryResult(
                verified = listOf(
                    tenantResp(1L, "acme") to membershipEntity(77L, 7L),
                    tenantResp(2L, "globex") to membershipEntity(88L, 7L),
                ),
                foundAnyMembership = true,
            )
        )
        val executor = IdentificationStageExecutor(discovery)
        val result = executor.execute(
            state(),
            stage(StageTypeEnum.IDENTIFICATION),
            req(identifier = "alice", password = "pw"),
        )
        // 多命中进选择态：不发证据、不识别，只交候选（现状语义）
        assertTrue(result.evidence.isEmpty())
        assertNull(result.identifiedMembershipInternalId)
        assertNull(result.identifiedUserInternalId)
        assertEquals(
            listOf(TenantCandidate("acme", "Acme", 77L), TenantCandidate("globex", "Globex", 88L)),
            result.tenantCandidates,
        )
    }

    @Test
    fun `identification multi verified candidate with null id throws invalid credentials`() {
        // 与单命中路径同口径：缺 membership 内部 id 按凭据无效抛错，不以 0L 静默流入候选
        val discovery = mock(CrossTenantCredentialDiscovery::class.java)
        `when`(discovery.discover("alice", "pw")).thenReturn(
            CrossTenantCredentialDiscovery.DiscoveryResult(
                verified = listOf(
                    tenantResp(1L, "acme") to membershipEntity(77L, 7L),
                    tenantResp(2L, "globex") to MembershipEntity(id = null, identityId = 7L, status = 1),
                ),
                foundAnyMembership = true,
            )
        )
        val executor = IdentificationStageExecutor(discovery)
        val ex = assertThrows<ProblemException> {
            executor.execute(state(), stage(StageTypeEnum.IDENTIFICATION), req(identifier = "alice", password = "pw"))
        }
        assertEquals(ErrorCodeEnum.INVALID_CREDENTIALS.problemCode, ex.code)
    }

    @Test
    fun `identification zero verified propagates invalid credentials`() {
        val discovery = mock(CrossTenantCredentialDiscovery::class.java)
        `when`(discovery.discover("ghost", "pw")).thenThrow(
            ProblemException(ErrorCodeEnum.INVALID_CREDENTIALS.problemCode, "用户名或密码错误")
        )
        val executor = IdentificationStageExecutor(discovery)
        val ex = assertThrows<ProblemException> {
            executor.execute(state(), stage(StageTypeEnum.IDENTIFICATION), req(identifier = "ghost", password = "pw"))
        }
        assertEquals(ErrorCodeEnum.INVALID_CREDENTIALS.problemCode, ex.code)
    }

    @Test
    fun `identification silently empty verified still throws invalid credentials`() {
        // 发现组件对"identifier 不存在 / 密码全不命中"静默返回空 verified
        // （抛错在 loginAcrossTenants 调用方）——执行器补齐同口径抛错
        val discovery = mock(CrossTenantCredentialDiscovery::class.java)
        `when`(discovery.discover("ghost", "pw")).thenReturn(
            CrossTenantCredentialDiscovery.DiscoveryResult(verified = emptyList(), foundAnyMembership = false)
        )
        val executor = IdentificationStageExecutor(discovery)
        val ex = assertThrows<ProblemException> {
            executor.execute(state(), stage(StageTypeEnum.IDENTIFICATION), req(identifier = "ghost", password = "pw"))
        }
        assertEquals(ErrorCodeEnum.INVALID_CREDENTIALS.problemCode, ex.code)
    }

    // ---------- MFA_VALIDATE ----------

    @Test
    fun `mfa validate success emits mfa evidence`() {
        val mfaService = mock(IMfaService::class.java)
        `when`(mfaService.verifyMfaCode(7L, "123456")).thenReturn(MfaVerifyResp.success(MfaTypeEnum.TOTP))
        val executor = MfaValidateStageExecutor(mfaService)
        val result = executor.execute(
            state(identifiedUserInternalId = 7L),
            stage(StageTypeEnum.MFA_VALIDATE),
            req(code = "123456"),
        )
        assertEquals(setOf(AuthnEvidenceEnum.MFA_PASSED), result.evidence)
        verify(mfaService).verifyMfaCode(7L, "123456")
    }

    @Test
    fun `mfa validate without identified user throws flow stage invalid`() {
        val executor = MfaValidateStageExecutor(mock(IMfaService::class.java))
        val ex = assertThrows<ProblemException> {
            executor.execute(state(), stage(StageTypeEnum.MFA_VALIDATE), req(code = "123456"))
        }
        assertEquals(ErrorCodeEnum.FLOW_STAGE_INVALID.problemCode, ex.code)
    }

    @Test
    fun `mfa validate wrong code throws invalid credentials`() {
        val mfaService = mock(IMfaService::class.java)
        `when`(mfaService.verifyMfaCode(7L, "000000")).thenReturn(MfaVerifyResp.failure("验证码错误"))
        val executor = MfaValidateStageExecutor(mfaService)
        val ex = assertThrows<ProblemException> {
            executor.execute(state(identifiedUserInternalId = 7L), stage(StageTypeEnum.MFA_VALIDATE), req(code = "000000"))
        }
        assertEquals(ErrorCodeEnum.INVALID_CREDENTIALS.problemCode, ex.code)
    }

    // ---------- TENANT_SELECTION ----------

    @Test
    fun `tenant selection picks candidate from session and emits evidence`() {
        val executor = TenantSelectionStageExecutor()
        val result = executor.execute(state(), stage(StageTypeEnum.TENANT_SELECTION), req(tenantCode = "acme"))
        assertEquals(setOf(AuthnEvidenceEnum.TENANT_SELECTED), result.evidence)
        assertEquals(77L, result.identifiedMembershipInternalId)
    }

    @Test
    fun `tenant selection unknown tenant throws flow stage invalid`() {
        val executor = TenantSelectionStageExecutor()
        val ex = assertThrows<ProblemException> {
            executor.execute(state(), stage(StageTypeEnum.TENANT_SELECTION), req(tenantCode = "nope"))
        }
        assertEquals(ErrorCodeEnum.FLOW_STAGE_INVALID.problemCode, ex.code)
        assertEquals("无效的租户选择", ex.message)
    }

    // ---------- METHOD_CHOOSER ----------

    @Test
    fun `method chooser password routes to identification via engine`() {
        val executor = MethodChooserStageExecutor(mock(SocialLoginService::class.java))
        val result = executor.execute(state(), stage(StageTypeEnum.METHOD_CHOOSER), req(method = "password"))
        // 空结果——引擎负责把 currentStage 切到 IDENTIFICATION binding
        assertTrue(result.evidence.isEmpty())
        assertNull(result.launch)
        assertNull(result.identifiedMembershipInternalId)
    }

    @Test
    fun `method chooser social returns launch payload`() {
        val socialLoginService = mock(SocialLoginService::class.java)
        // 精确参数桩化：同时锁定静态 redirect_uri 与 flowToken 传参
        val expectedRedirectUri = "/v1/connectors/wecom/redirect-callback"
        `when`(socialLoginService.getAuthorizationInfo(42L, "wecom", expectedRedirectUri, "flow-token")).thenReturn(
            AuthorizationInfo(
                authUrl = "https://open.work.weixin.qq.com/authorize",
                state = "s-1",
                mode = LoginMode.REDIRECT,
                sdkUrl = null,
                params = mapOf("appid" to "ww1"),
            )
        )
        val executor = MethodChooserStageExecutor(socialLoginService)
        val result = executor.execute(state(), stage(StageTypeEnum.METHOD_CHOOSER), req(method = "social:wecom"))
        val launch = result.launch
        assertEquals("redirect", launch?.mode)
        assertEquals("https://open.work.weixin.qq.com/authorize", launch?.authUrl)
        assertEquals("s-1", launch?.state)
        assertEquals(mapOf("appid" to "ww1"), launch?.params)
        assertNull(launch?.sdkUrl)
        verify(socialLoginService).getAuthorizationInfo(42L, "wecom", expectedRedirectUri, "flow-token")
    }

    @Test
    fun `method chooser embedded social maps sdk url and mode`() {
        val socialLoginService = mock(SocialLoginService::class.java)
        `when`(
            socialLoginService.getAuthorizationInfo(42L, "wecom", "/v1/connectors/wecom/redirect-callback", "flow-token")
        ).thenReturn(
            AuthorizationInfo(
                authUrl = "https://open.weixin.qq.com/connect/qrconnect",
                state = "s-2",
                mode = LoginMode.EMBEDDED,
                sdkUrl = "https://res.wx.qq.com/wwopen/js/jsapi/jwx.js",
                params = emptyMap(),
            )
        )
        val executor = MethodChooserStageExecutor(socialLoginService)
        val result = executor.execute(state(), stage(StageTypeEnum.METHOD_CHOOSER), req(method = "social:wecom"))
        val launch = result.launch
        assertEquals("embedded", launch?.mode)
        assertEquals("https://res.wx.qq.com/wwopen/js/jsapi/jwx.js", launch?.sdkUrl)
    }

    @Test
    fun `method chooser passkey and qr return direct launch`() {
        val executor = MethodChooserStageExecutor(mock(SocialLoginService::class.java))
        assertEquals("direct", executor.execute(state(), stage(StageTypeEnum.METHOD_CHOOSER), req(method = "passkey")).launch?.mode)
        assertEquals("direct", executor.execute(state(), stage(StageTypeEnum.METHOD_CHOOSER), req(method = "qr")).launch?.mode)
    }

    @Test
    fun `method chooser unknown method throws flow stage invalid`() {
        val executor = MethodChooserStageExecutor(mock(SocialLoginService::class.java))
        val ex = assertThrows<ProblemException> {
            executor.execute(state(), stage(StageTypeEnum.METHOD_CHOOSER), req(method = "sms"))
        }
        assertEquals(ErrorCodeEnum.FLOW_STAGE_INVALID.problemCode, ex.code)
    }
}
