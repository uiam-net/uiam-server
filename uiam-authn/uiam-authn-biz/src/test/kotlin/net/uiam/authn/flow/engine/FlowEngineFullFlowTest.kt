package net.uiam.authn.flow.engine

import java.time.Instant
import java.time.OffsetDateTime
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.anyLong
import org.mockito.Mockito.anyString
import org.mockito.Mockito.atLeastOnce
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.domain.enums.MfaTypeEnum
import net.uiam.authn.domain.event.AccountLockoutEvent
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.domain.resp.MfaVerifyResp
import net.uiam.authn.flow.domain.entity.AuthnFlowEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowPolicyBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowStageBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnPolicyEntity
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.enums.AuthnEvidenceEnum
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.domain.req.FlowInstanceCreateReq
import net.uiam.authn.flow.domain.req.StageExecuteReq
import net.uiam.authn.flow.policy.FlowPolicyEvaluator
import net.uiam.authn.flow.repository.AuthnAppFlowBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowPolicyBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowRepository
import net.uiam.authn.flow.repository.AuthnFlowStageBindingRepository
import net.uiam.authn.flow.repository.AuthnPolicyRepository
import net.uiam.authn.flow.repository.AuthnStageRepository
import net.uiam.authn.flow.stage.IdentificationStageExecutor
import net.uiam.authn.flow.stage.MethodChooserStageExecutor
import net.uiam.authn.flow.stage.MfaValidateStageExecutor
import net.uiam.authn.flow.stage.TenantSelectionStageExecutor
import net.uiam.authn.flow.store.FlowEngineProperties
import net.uiam.authn.flow.store.FlowSessionState
import net.uiam.authn.flow.store.InMemoryFlowSessionStore
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.service.impl.CrossTenantCredentialDiscovery
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.exception.AccountLockedException
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * FlowEngine 全链路测试（task-10，spec §十"引擎全链路测试"层）。
 *
 * fakes 形态：store 用 [InMemoryFlowSessionStore]；仓储/服务 mock（Mockito）；
 * 执行器用 task-9 真实实现 + mock 依赖（discovery/mfaService/socialLoginService）；
 * FlowBindingLoader / FlowResolver / FlowEngine 为被测真实实现。
 *
 * bindings 列表 = 种子形状（终审 C1b 修订：identification@10 / tenant_selection@20 /
 * mfa_validate@30，固定 id/uuid 字面量取自 data/17-init-authn-flows.yaml），
 * mfa binding 挂 REQUIRE user.mfaEnabled、tenant binding 挂 REQUIRE flow.tenantCandidates > 1。
 *
 * 用例覆盖 spec §十全链路：账密→MFA→token、MFA 关闭跳过（与现状等价）、
 * 跨租户选择、多命中 + MFA 开启选择后强制补验（终审 C1c）、单租户跳过选择、
 * flow 级 DENY、binding 不匹配、MFA 验码重试封顶、硬 TTL 过期、
 * 社交回填 recordPrimaryFactor 续步、mid-flight 回填拒绝（终审 I1）。
 */
class FlowEngineFullFlowTest {

    private val store = InMemoryFlowSessionStore()

    // ---------- Task 2 种子字面量（data/17-init-authn-flows.yaml，不得改动） ----------

    private val flowId = 9001770000000000001L
    private val flowUuid = "0198aaaa-7f01-7def-9001-000000000001"
    private val flowSlug = "default-authentication"

    private val stageIdentId = 9001770000000000011L
    private val stageMfaId = 9001770000000000012L
    private val stageTenantId = 9001770000000000013L

    private val policyMfaId = 9001770000000000021L
    private val policyCandidatesId = 9001770000000000022L

    private val bIdentId = 9001770000000000031L
    private val bMfaId = 9001770000000000032L
    private val bTenantId = 9001770000000000033L

    private val bIdentUuid = "0198aaaa-7f01-7def-9001-000000000031"
    private val bMfaUuid = "0198aaaa-7f01-7def-9001-000000000032"
    private val bTenantUuid = "0198aaaa-7f01-7def-9001-000000000033"

    // ---------- 测试实体辅助 ----------

    private fun systemFlow() = AuthnFlowEntity(
        id = flowId, uuid = flowUuid, tenantId = 0, slug = flowSlug,
        name = "默认登录流程", designation = "AUTHENTICATION", enabled = true, system = true,
    )

    private fun stage(id: Long, type: StageTypeEnum, name: String) = AuthnStageEntity(
        id = id, uuid = "stage-uuid-$id", tenantId = 0, name = name, stageType = type.name, enabled = true,
    )

    private fun stageBindingRow(id: Long, uuid: String, stageId: Long, orderNum: Int) =
        AuthnFlowStageBindingEntity(
            id = id, uuid = uuid, tenantId = 0, flowId = flowId, stageId = stageId, orderNum = orderNum,
        )

    private fun policy(id: Long, name: String, mode: String, condition: String) = AuthnPolicyEntity(
        id = id, uuid = "policy-uuid-$id", tenantId = 0, name = name, mode = mode, condition = condition, enabled = true,
    )

    private fun policyBindingRow(id: Long, stageBindingId: Long?, policyId: Long, negate: Boolean = false) =
        AuthnFlowPolicyBindingEntity(
            id = id, uuid = "fpb-$id", tenantId = 0, flowId = null,
            stageBindingId = stageBindingId, policyId = policyId, negate = negate,
        )

    private fun flowPolicyBindingRow(id: Long, policyId: Long, negate: Boolean = false) =
        AuthnFlowPolicyBindingEntity(
            id = id, uuid = "fpb-$id", tenantId = 0, flowId = flowId,
            stageBindingId = null, policyId = policyId, negate = negate,
        )

    private fun tenantResp(internalId: Long, code: String) = TenantResp(
        internalId = internalId, id = "tenant-uuid-$internalId", code = code,
        name = code.replaceFirstChar { it.uppercase() }, status = 1,
    )

    private fun membershipEntity(id: Long) = MembershipEntity(id = id, identityId = id * 10, status = 1)

    private fun membershipResp(internalId: Long, tenantInternalId: Long, username: String) = MembershipResp(
        id = "membership-uuid-$internalId", internalId = internalId,
        tenantId = "tenant-uuid-$tenantInternalId", internalTenantId = tenantInternalId,
        spaceId = null, username = username, memberType = "STANDARD", status = 1, isPrimary = true,
        identityId = "identity-uuid-${internalId * 10}",
        createdAt = OffsetDateTime.now(), updatedAt = OffsetDateTime.now(),
    )

    // ---------- 装配辅助（真实 bindings 形状 + mock 依赖） ----------

    private class Fixture(
        val engine: FlowEngine,
        val store: InMemoryFlowSessionStore,
        val mfaService: IMfaService,
        val tokenService: ITokenService,
        val membershipBaseService: IMembershipBaseService,
        val tenantService: ITenantBaseService,
        val eventPublisher: ApplicationEventPublisher,
        val loginAttemptTracker: RedisLoginAttemptTracker,
    )

    /**
     * 组装全链路引擎：默认流程（种子形状）+ 可选 DENY policy（flow 级 / mfa binding 级）。
     *
     * @param mfaEnabled MFA 验码通过的用户是否开启 MFA（注入 buildEvalContext 的 user.mfaEnabled）
     * @param verified IDENTIFICATION 批量验密的命中候选（单命中=直接识别，多命中=候选选择态）
     * @param flowDenyPolicies flow 级 DENY policy 绑定（start 即拒，policyId 从 91 起）
     * @param mfaBindingDenyNegate 非 null 时给 mfa binding 追加 DENY policy（推进中拒，policyId=92）
     * @param locked 锁定用户口径（isLocked("alice")=true，审查 H1 门禁）
     */
    private fun engine(
        mfaEnabled: Boolean,
        verified: List<Pair<TenantResp, MembershipEntity>> = listOf(tenantResp(1L, "acme") to membershipEntity(77L)),
        flowDenyPolicies: List<Pair<Long, Boolean>> = emptyList(),
        mfaBindingDenyNegate: Boolean? = null,
        locked: Boolean = false,
    ): Fixture {
        // ----- 仓储 mock：形状对齐 Task 2 种子 -----
        val flowRepo = mock(AuthnFlowRepository::class.java)
        `when`(flowRepo.findSystemBySlug(flowSlug)).thenReturn(systemFlow())

        val appBindingRepo = mock(AuthnAppFlowBindingRepository::class.java)

        val stageBindingRepo = mock(AuthnFlowStageBindingRepository::class.java)
        `when`(stageBindingRepo.listByFlowOrdered(flowId)).thenReturn(
            listOf(
                stageBindingRow(bIdentId, bIdentUuid, stageIdentId, 10),
                stageBindingRow(bTenantId, bTenantUuid, stageTenantId, 20),
                stageBindingRow(bMfaId, bMfaUuid, stageMfaId, 30),
            )
        )

        val stageRepo = mock(AuthnStageRepository::class.java)
        `when`(stageRepo.findById(stageIdentId)).thenReturn(stage(stageIdentId, StageTypeEnum.IDENTIFICATION, "账密识别"))
        `when`(stageRepo.findById(stageMfaId)).thenReturn(stage(stageMfaId, StageTypeEnum.MFA_VALIDATE, "MFA 二次验证"))
        `when`(stageRepo.findById(stageTenantId)).thenReturn(stage(stageTenantId, StageTypeEnum.TENANT_SELECTION, "租户选择"))

        val policyBindingRepo = mock(AuthnFlowPolicyBindingRepository::class.java)
        `when`(policyBindingRepo.listByStageBinding(bMfaId)).thenReturn(
            buildList {
                add(policyBindingRow(41L, bMfaId, policyMfaId))
                if (mfaBindingDenyNegate != null) {
                    add(policyBindingRow(43L, bMfaId, 92L, negate = mfaBindingDenyNegate))
                }
            }
        )
        `when`(policyBindingRepo.listByStageBinding(bTenantId)).thenReturn(
            listOf(policyBindingRow(42L, bTenantId, policyCandidatesId))
        )
        `when`(policyBindingRepo.listByStageBinding(bIdentId)).thenReturn(emptyList())
        if (flowDenyPolicies.isNotEmpty()) {
            `when`(policyBindingRepo.listByFlow(flowId)).thenReturn(
                flowDenyPolicies.mapIndexed { idx, (_, negate) -> flowPolicyBindingRow(90L + idx, 91L + idx, negate) }
            )
        } else {
            `when`(policyBindingRepo.listByFlow(flowId)).thenReturn(emptyList())
        }

        val policyRepo = mock(AuthnPolicyRepository::class.java)
        `when`(policyRepo.findById(policyMfaId))
            .thenReturn(policy(policyMfaId, "内置-要求MFA", "REQUIRE", "user.mfaEnabled"))
        `when`(policyRepo.findById(policyCandidatesId))
            .thenReturn(policy(policyCandidatesId, "内置-多租户候选", "REQUIRE", "flow.tenantCandidates > 1"))
        // 测试追加的 flow 级 DENY policy（id 从 91 起，negate 随绑定行）
        flowDenyPolicies.forEachIndexed { idx, _ ->
            `when`(policyRepo.findById(91L + idx)).thenReturn(
                policy(91L + idx, "测试-拒绝门$idx", "DENY", "'a' == 'a'")
            )
        }
        // mfa binding 级追加 DENY（审查 L4：推进中拒绝，真实 token 存在）
        if (mfaBindingDenyNegate != null) {
            `when`(policyRepo.findById(92L)).thenReturn(
                policy(92L, "测试-拒绝门-binding", "DENY", "'a' == 'a'")
            )
        }

        // ----- 执行器：Task 9 真实实现 + mock 依赖 -----
        val discovery = mock(CrossTenantCredentialDiscovery::class.java)
        // eq/any 的返回值进 Kotlin 非空参数需 Elvis 兜底（仓内既有约定，见 IpBlacklistGuardTest）
        `when`(discovery.discover(eq("alice") ?: "alice", eq("pw") ?: "pw")).thenReturn(
            CrossTenantCredentialDiscovery.DiscoveryResult(verified = verified, foundAnyMembership = verified.isNotEmpty())
        )
        // 错误密码：候选存在但凭据不命中（审查 H1 失败计数路径）
        `when`(discovery.discover(eq("alice") ?: "alice", eq("wrongpw") ?: "wrongpw")).thenReturn(
            CrossTenantCredentialDiscovery.DiscoveryResult(verified = emptyList(), foundAnyMembership = true)
        )
        val identificationExecutor = IdentificationStageExecutor(discovery)

        val mfaService = mock(IMfaService::class.java)
        `when`(mfaService.isMfaEnabled(anyLong())).thenReturn(mfaEnabled)
        `when`(mfaService.verifyMfaCode(anyLong(), anyString())).thenReturn(MfaVerifyResp.failure("验证码错误"))
        `when`(mfaService.verifyMfaCode(anyLong(), eq("654321") ?: "654321")).thenReturn(MfaVerifyResp.success(MfaTypeEnum.TOTP))
        val mfaExecutor = MfaValidateStageExecutor(mfaService)

        val tenantSelectionExecutor = TenantSelectionStageExecutor()
        val methodChooserExecutor = MethodChooserStageExecutor(mock(SocialLoginService::class.java))

        // ----- 服务 mock -----
        val membershipBaseService = mock(IMembershipBaseService::class.java)
        verified.forEach { (tenant, membership) ->
            val internalId = requireNotNull(membership.id)
            `when`(membershipBaseService.getById(internalId)).thenReturn(
                membershipResp(internalId, requireNotNull(tenant.internalId), "alice")
            )
        }

        val tenantService = mock(ITenantBaseService::class.java)
        verified.forEach { (tenant, _) ->
            `when`(tenantService.getById(requireNotNull(tenant.internalId))).thenReturn(tenant)
        }

        val tokenService = mock(ITokenService::class.java)
        `when`(
            tokenService.generateToken(anyLong(), anyString(), anyString(), anyLong(), anyString(), anyString(), eq(null), any())
        ).thenReturn(AuthTokenResp(accessToken = "access-token-1", tokenType = "Bearer", expiresIn = 3600L, refreshToken = "refresh-token-1"))

        val eventPublisher = mock(ApplicationEventPublisher::class.java)

        // 防爆破（审查 H1）：默认未锁定、失败计数从 0 起（mock 默认 false/0，显式桩化锁定口径）
        val loginAttemptTracker = mock(RedisLoginAttemptTracker::class.java)
        if (locked) {
            `when`(loginAttemptTracker.isLocked("alice")).thenReturn(true)
        }
        val loginAttemptService = mock(ILoginAttemptService::class.java)

        val bindingLoader = FlowBindingLoader(stageBindingRepo, stageRepo, policyBindingRepo, policyRepo)
        val resolver = FlowResolver(flowRepo, appBindingRepo) { null }
        val engine = FlowEngine(
            store = store,
            bindingLoader = bindingLoader,
            resolver = resolver,
            executors = mapOf(
                StageTypeEnum.IDENTIFICATION to identificationExecutor,
                StageTypeEnum.MFA_VALIDATE to mfaExecutor,
                StageTypeEnum.TENANT_SELECTION to tenantSelectionExecutor,
                StageTypeEnum.METHOD_CHOOSER to methodChooserExecutor,
            ),
            policyEvaluator = FlowPolicyEvaluator(),
            membershipBaseService = membershipBaseService,
            tenantService = tenantService,
            mfaService = mfaService,
            tokenService = tokenService,
            eventPublisher = eventPublisher,
            props = FlowEngineProperties(),
            loginAttemptTracker = loginAttemptTracker,
            loginAttemptService = loginAttemptService,
            loginSecurityProperties = LoginSecurityProperties(),
            // I3 端口：全链路用例不关注 method_options 装配，按旧形状默认值降级
            loginOptionsPort = FlowLoginOptionsPort { FlowLoginMethodAvailability() },
        )
        return Fixture(engine, store, mfaService, tokenService, membershipBaseService, tenantService, eventPublisher, loginAttemptTracker)
    }

    private fun startReq() = FlowInstanceCreateReq(flowSlug = flowSlug)

    private fun identifyReq() = StageExecuteReq(identifier = "alice", password = "pw")

    // ---------- 1. 账密 → MFA → token ----------

    @Test
    fun `password then mfa then token`() {
        val f = engine(mfaEnabled = true)

        val started = f.engine.start(startReq())
        assertEquals("PENDING", started.state)
        assertEquals(StageTypeEnum.IDENTIFICATION.name, started.currentStage?.stageType)

        val afterIdent = f.engine.executeStage(started.flowToken, started.currentStage?.bindingUuid ?: "", identifyReq())
        assertEquals("PENDING", afterIdent.state)
        assertEquals(StageTypeEnum.MFA_VALIDATE.name, afterIdent.currentStage?.stageType)
        assertTrue(afterIdent.passedEvidence.contains(AuthnEvidenceEnum.PASSWORD_PASSED.name))

        val completed = f.engine.executeStage(
            afterIdent.flowToken, afterIdent.currentStage?.bindingUuid ?: "", StageExecuteReq(code = "654321")
        )
        assertEquals("COMPLETED", completed.state)
        assertTrue(completed.result?.accessToken?.isNotBlank() == true)
        assertEquals(
            listOf(AuthnEvidenceEnum.PASSWORD_PASSED.name, AuthnEvidenceEnum.MFA_PASSED.name).sorted(),
            completed.passedEvidence.sorted(),
        )
        // token 签发形状（IdentityLoginServiceImpl.performLogin §2）：clientId 与 identity_uuid extraClaims
        @Suppress("UNCHECKED_CAST")
        val claimsCaptor = ArgumentCaptor.forClass(Map::class.java) as ArgumentCaptor<Map<String, String>>
        verify(f.tokenService).generateToken(
            eq(77L), eq("alice") ?: "alice", eq("acme"), eq(1L), eq("Acme"), eq("acme-login-client"), eq(null), claimsCaptor.capture()
        )
        assertEquals("identity-uuid-770", claimsCaptor.value["identity_uuid"])
        // 识别成功清除跨会话失败记录（与 loginAcrossTenants 单命中分支同口径）
        verify(f.loginAttemptTracker).loginSucceeded("alice")
    }

    // ---------- 2. MFA 关闭 → 跳过直达 token（与现状 isMfaEnabled=false 等价） ----------

    @Test
    fun `mfa disabled skips to token - equivalence with legacy default`() {
        val f = engine(mfaEnabled = false)

        val started = f.engine.start(startReq())
        val afterIdent = f.engine.executeStage(started.flowToken, started.currentStage?.bindingUuid ?: "", identifyReq())

        assertEquals("COMPLETED", afterIdent.state)
        assertTrue(afterIdent.passedEvidence.contains(AuthnEvidenceEnum.PASSWORD_PASSED.name))
        assertTrue(!afterIdent.passedEvidence.contains(AuthnEvidenceEnum.MFA_PASSED.name))
        assertTrue(afterIdent.result?.accessToken?.isNotBlank() == true)
        // MFA 验码从未被调用（REQUIRE 不满足跳过，而非失败）
        verify(f.mfaService, never()).verifyMfaCode(anyLong(), anyString())
    }

    // ---------- 3. 跨租户候选 → 租户选择 → token ----------

    @Test
    fun `cross tenant candidates route to tenant selection`() {
        val f = engine(
            mfaEnabled = false,
            verified = listOf(
                tenantResp(1L, "acme") to membershipEntity(77L),
                tenantResp(2L, "globex") to membershipEntity(88L),
            ),
        )

        val started = f.engine.start(startReq())
        val afterIdent = f.engine.executeStage(started.flowToken, started.currentStage?.bindingUuid ?: "", identifyReq())

        // REQUIRE flow.tenantCandidates > 1 满足 → TENANT_SELECTION 不跳过
        assertEquals("PENDING", afterIdent.state)
        assertEquals(StageTypeEnum.TENANT_SELECTION.name, afterIdent.currentStage?.stageType)
        assertEquals(2, afterIdent.currentStage?.payload?.tenants?.size)

        val completed = f.engine.executeStage(
            afterIdent.flowToken, afterIdent.currentStage?.bindingUuid ?: "", StageExecuteReq(tenantCode = "acme")
        )
        assertEquals("COMPLETED", completed.state)
        assertTrue(completed.passedEvidence.contains(AuthnEvidenceEnum.TENANT_SELECTED.name))
        assertEquals("acme", completed.tenant?.code)
        verify(f.tokenService).generateToken(
            eq(77L), eq("alice") ?: "alice", eq("acme"), eq(1L), eq("Acme"), eq("acme-login-client"), eq(null), any()
        )
    }

    // ---------- 3b. 多命中 + MFA 开启 → 选择后必须补验（终审 C1c，与 legacy 等价） ----------

    @Test
    fun `multi hit with mfa enabled forces mfa after tenant selection`() {
        val f = engine(
            mfaEnabled = true,
            verified = listOf(
                tenantResp(1L, "acme") to membershipEntity(77L),
                tenantResp(2L, "globex") to membershipEntity(88L),
            ),
        )

        val started = f.engine.start(startReq())
        val afterIdent = f.engine.executeStage(started.flowToken, started.currentStage?.bindingUuid ?: "", identifyReq())
        assertEquals(StageTypeEnum.TENANT_SELECTION.name, afterIdent.currentStage?.stageType)

        val afterSelection = f.engine.executeStage(
            afterIdent.flowToken, afterIdent.currentStage?.bindingUuid ?: "", StageExecuteReq(tenantCode = "acme")
        )

        // C1（终审）：选择后 user id 已随 TENANT_SELECTED 回填 → REQUIRE user.mfaEnabled
        // 命中 → 必须进 MFA_VALIDATE，不得直接 COMPLETED（legacy
        // performLogin(passwordVerified=true) 选择后强制 isMfaEnabled 补验的等价路径）
        assertEquals("PENDING", afterSelection.state, "多命中 + MFA 开启时选择后不得直接完成")
        assertEquals(StageTypeEnum.MFA_VALIDATE.name, afterSelection.currentStage?.stageType)
        assertNull(afterSelection.result, "补验未通过不得提前下发 token")
        // C1a：TENANT_SELECTED 合并同步回填 user id（user id ≡ membership id 口径）
        assertEquals(77L, store.load(afterSelection.flowToken)?.identifiedUserInternalId)

        val completed = f.engine.executeStage(
            afterSelection.flowToken, afterSelection.currentStage?.bindingUuid ?: "", StageExecuteReq(code = "654321")
        )
        assertEquals("COMPLETED", completed.state)
        assertTrue(completed.result?.accessToken?.isNotBlank() == true)
    }

    // ---------- 4. 单租户 → 跳过租户选择（与现状等价） ----------

    @Test
    fun `single tenant skips tenant selection`() {
        val f = engine(mfaEnabled = false)

        val started = f.engine.start(startReq())
        val afterIdent = f.engine.executeStage(started.flowToken, started.currentStage?.bindingUuid ?: "", identifyReq())

        assertEquals("COMPLETED", afterIdent.state)
        assertTrue(!afterIdent.passedEvidence.contains(AuthnEvidenceEnum.TENANT_SELECTED.name))
        assertEquals("acme", afterIdent.tenant?.code)
    }

    // ---------- 5. DENY policy → DENIED（flow 级 start 即拒 + binding 级推进中拒） ----------

    @Test
    fun `flow deny policy produces DENIED state`() {
        // Part A：flow 级 DENY——start 返回 DENIED + denial_reason（brief 形状）。
        // negate=true + 恒真条件：若 FlowBindingLoader 未把 binding.negate 拷入 policy 实体，
        // DENY 判定恒通过 → 不会 DENIED → 本测试红（同时锁定裁决 negate 组装）
        val f = engine(mfaEnabled = false, flowDenyPolicies = listOf(91L to true))
        val resp = f.engine.start(startReq())
        assertEquals("DENIED", resp.state)
        assertTrue(resp.denialReason?.contains("测试-拒绝门0") == true)

        // Part B（审查 L4）：binding 级 DENY 在推进中触发——用真实 token 断言会话被作废
        val f2 = engine(mfaEnabled = true, mfaBindingDenyNegate = true)
        val started = f2.engine.start(startReq())
        assertEquals("PENDING", started.state)
        val afterIdent = f2.engine.executeStage(started.flowToken, started.currentStage?.bindingUuid ?: "", identifyReq())
        assertEquals("DENIED", afterIdent.state)
        assertTrue(afterIdent.denialReason?.contains("测试-拒绝门-binding") == true)
        // 会话存在过（start 成功），DENIED 终态即作废——非平凡断言
        assertNull(store.load(started.flowToken))
    }

    // ---------- 6. 错误的 bindingUuid 拒绝 ----------

    @Test
    fun `wrong binding uuid rejected`() {
        val f = engine(mfaEnabled = true)

        val started = f.engine.start(startReq())
        val ex = assertThrows<ProblemException> {
            f.engine.executeStage(started.flowToken, "wrong-binding-uuid", identifyReq())
        }
        assertEquals(ErrorCodeEnum.FLOW_STAGE_INVALID.problemCode, ex.code)
    }

    // ---------- 7. 同一 MFA stage 重试封顶 → 会话作废（6 位码爆破面） ----------

    @Test
    fun `retry limit invalidates session`() {
        val f = engine(mfaEnabled = true)

        val started = f.engine.start(startReq())
        val afterIdent = f.engine.executeStage(started.flowToken, started.currentStage?.bindingUuid ?: "", identifyReq())
        val mfaBindingUuid = afterIdent.currentStage?.bindingUuid ?: ""

        // 前 5 次（maxStageRetries=5）错码：INVALID_CREDENTIALS，会话仍存活
        repeat(5) {
            val ex = assertThrows<ProblemException> {
                f.engine.executeStage(afterIdent.flowToken, mfaBindingUuid, StageExecuteReq(code = "000000"))
            }
            assertEquals(ErrorCodeEnum.INVALID_CREDENTIALS.problemCode, ex.code)
        }
        assertNotNull(store.load(afterIdent.flowToken))

        // 第 6 次：FLOW_RETRY_LIMIT，会话作废（无论提交对错）
        val ex6 = assertThrows<ProblemException> {
            f.engine.executeStage(afterIdent.flowToken, mfaBindingUuid, StageExecuteReq(code = "654321"))
        }
        assertEquals(ErrorCodeEnum.FLOW_RETRY_LIMIT.problemCode, ex6.code)
        assertNull(store.load(afterIdent.flowToken))
    }

    // ---------- 8. 硬 TTL 过期 → 拒绝恢复 ----------

    @Test
    fun `hard ttl expiry rejects resume`() {
        val f = engine(mfaEnabled = true)

        val started = f.engine.start(startReq())
        // 直接改写存储内会话的硬上限为已过时刻（模拟自然流逝）
        val state = store.load(started.flowToken)!!
        store.save(
            FlowSessionState(
                flowToken = state.flowToken, flowInternalId = state.flowInternalId, flowSlug = state.flowSlug,
                designation = state.designation, tenantInternalId = state.tenantInternalId,
                tenantCode = state.tenantCode, tenantName = state.tenantName, spaceInternalId = state.spaceInternalId,
                appClientId = state.appClientId, appUuid = state.appUuid,
                clientIp = state.clientIp, userAgent = state.userAgent,
                currentBindingUuid = state.currentBindingUuid, passedEvidence = state.passedEvidence,
                identifiedMembershipInternalId = state.identifiedMembershipInternalId,
                identifiedUserInternalId = state.identifiedUserInternalId,
                tenantCandidates = state.tenantCandidates, stageRetries = state.stageRetries,
                hardExpiresAt = Instant.now().minusSeconds(1),
            ),
            java.time.Duration.ofMinutes(15),
        )

        val ex = assertThrows<ProblemException> { f.engine.load(started.flowToken) }
        assertEquals(ErrorCodeEnum.FLOW_SESSION_EXPIRED.problemCode, ex.code)
        // 过期即作废
        assertNull(store.load(started.flowToken))
    }

    // ---------- 9. 社交回填 primary factor → MFA continuation ----------

    @Test
    fun `recordPrimaryFactor issues continuation when mfa required`() {
        val f = engine(mfaEnabled = true)

        val started = f.engine.start(startReq())
        // 模拟社交登录在外部端点完成，回填主因子证据（未走 IDENTIFICATION stage）
        val continued = f.engine.recordPrimaryFactor(started.flowToken, 77L, 77L)

        assertEquals("PENDING", continued.state)
        assertEquals(StageTypeEnum.MFA_VALIDATE.name, continued.currentStage?.stageType)
        assertTrue(continued.passedEvidence.contains(AuthnEvidenceEnum.PRIMARY_FACTOR_PASSED.name))

        val completed = f.engine.executeStage(
            continued.flowToken, continued.currentStage?.bindingUuid ?: "", StageExecuteReq(code = "654321")
        )
        assertEquals("COMPLETED", completed.state)
        assertTrue(completed.result?.accessToken?.isNotBlank() == true)
    }

    // ---------- 9b. mid-flight 会话回填拒绝（终审 I1）：账密已过 → 社交端点回填 → 拒绝 ----------

    @Test
    fun `backfill rejected on mid-flight session with password already passed`() {
        val f = engine(mfaEnabled = true)

        val started = f.engine.start(startReq())
        val afterIdent = f.engine.executeStage(started.flowToken, started.currentStage?.bindingUuid ?: "", identifyReq())
        assertTrue(afterIdent.passedEvidence.contains(AuthnEvidenceEnum.PASSWORD_PASSED.name))

        // 账密已过的 mid-flight 会话（当前停在 mfa_validate）：携带该 flow_token 到
        // 社交/QR/Passkey 端点回填另一身份的证据——不得覆盖已识别身份、不得绕过
        // 当前 binding 的策略门（mfa_validate 的 REQUIRE 补验语义）
        val ex = assertThrows<ProblemException> {
            f.engine.recordPrimaryFactor(started.flowToken, 88L, 88L)
        }
        assertEquals(ErrorCodeEnum.FLOW_STAGE_INVALID.problemCode, ex.code)
        // 会话不被破坏：已识别身份保持账密分支的结论，验码仍可走完
        val state = store.load(afterIdent.flowToken)
        assertNotNull(state)
        assertEquals(77L, state.identifiedMembershipInternalId)
        assertEquals(77L, state.identifiedUserInternalId)
        assertTrue(!state.passedEvidence.contains(AuthnEvidenceEnum.PRIMARY_FACTOR_PASSED.name))
        val completed = f.engine.executeStage(
            afterIdent.flowToken, afterIdent.currentStage?.bindingUuid ?: "", StageExecuteReq(code = "654321")
        )
        assertEquals("COMPLETED", completed.state)
        // 回填被拒后 token 只能来自账密链路的一次签发
        verify(f.tokenService, times(1)).generateToken(anyLong(), anyString(), anyString(), anyLong(), anyString(), anyString(), any(), any())
    }

    // ---------- 10. 锁定用户发起 IDENTIFICATION → AccountLockedException（审查 H1） ----------

    @Test
    fun `locked identifier rejects identification with legacy exception`() {
        val f = engine(mfaEnabled = true, locked = true)

        val started = f.engine.start(startReq())
        val ex = assertThrows<AccountLockedException> {
            f.engine.executeStage(started.flowToken, started.currentStage?.bindingUuid ?: "", identifyReq())
        }
        assertEquals(ErrorCodeEnum.ACCOUNT_LOCKED, ex.errorCode)
        // 锁定门槛先于一切执行（与 loginAcrossTenants 同位语义）：验密从未发生
        verify(f.loginAttemptTracker).isLocked("alice")
        verify(f.loginAttemptTracker).getRemainingLockTime("alice")
        // 锁定拒绝不作废会话（用户解锁后可继续）
        assertNotNull(store.load(started.flowToken))
    }

    // ---------- 11. IDENTIFICATION 失败计数 → 达阈值发锁定事件（审查 H1） ----------

    @Test
    fun `identification failures count into tracker and raise lockout event`() {
        val f = engine(mfaEnabled = true)
        // loginSecurityProperties 默认 maxAttempts=5：第 5 次失败达到阈值
        `when`(f.loginAttemptTracker.loginFailed("alice")).thenReturn(5)

        val started = f.engine.start(startReq())
        val ex = assertThrows<ProblemException> {
            f.engine.executeStage(
                started.flowToken, started.currentStage?.bindingUuid ?: "",
                StageExecuteReq(identifier = "alice", password = "wrongpw"),
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_CREDENTIALS.problemCode, ex.code)
        verify(f.loginAttemptTracker).loginFailed("alice")

        // onLoginFailure 等价语义：达阈值发布 AccountLockoutEvent（监听器为审计侧既有范式）；
        // capture 需掠过同通道的 FlowLifecycleEvent（STARTED 等），按类型过滤
        val eventCaptor = ArgumentCaptor.forClass(Any::class.java)
        verify(f.eventPublisher, atLeastOnce()).publishEvent(eventCaptor.capture() ?: Any())
        val event = eventCaptor.allValues.filterIsInstance<AccountLockoutEvent>().single()
        assertEquals("alice", event.identifier)
        assertEquals(5, event.failureCount)

        // 未达 stageRetries 封顶：会话仍存活（跨会话锁定与会话内上限两层并存）
        assertNotNull(store.load(started.flowToken))
    }
}
