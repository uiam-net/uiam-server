package net.uiam.authn.flow.engine

import java.time.OffsetDateTime
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.anyLong
import org.mockito.Mockito.anyString
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.domain.enums.MfaTypeEnum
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
import net.uiam.authn.flow.stage.MfaValidateStageExecutor
import net.uiam.authn.flow.store.FlowEngineProperties
import net.uiam.authn.flow.store.InMemoryFlowSessionStore
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.service.impl.CrossTenantCredentialDiscovery
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 替代方式主因子证据回填契约测试（task-14，spec §6.3）。
 *
 * 固化 [FlowEngine.recordPrimaryFactor] 的三行为（task-10 已实现，本测试钉死回填契约，
 * 供 task-14 四端点接线回归对照）：
 * 1. 无 MFA binding（或 REQUIRE 不满足）→ COMPLETED + 一次性下发 result token；
 * 2. MFA REQUIRE 命中 → PENDING continuation（currentStage=MFA_VALIDATE），
 *    后续 stage 可继续驱动至 COMPLETED；
 * 3. 未知 / 已过期 token → FLOW_SESSION_EXPIRED。
 *
 * fakes 形态同 [FlowEngineFullFlowTest]：store 用 [InMemoryFlowSessionStore]，
 * 仓储/服务 mock（Mockito）；bindings 取 ident（order 10）+ 可选 mfa（order 20）。
 * recordPrimaryFactor 不解析执行器表，executors 仅 mfa 用例需要（续步验证用真实执行器）。
 */
class PrimaryFactorBackfillTest {

    private val store = InMemoryFlowSessionStore()

    // ---------- bindings 字面量（形状对齐 Task 2 种子，id 本测试内自洽） ----------

    private val flowId = 9001770000000001001L
    private val flowSlug = "default-authentication"

    private val stageIdentId = 9001770000000001011L
    private val stageMfaId = 9001770000000001012L

    private val policyMfaId = 9001770000000001021L

    private val bIdentId = 9001770000000001031L
    private val bMfaId = 9001770000000001032L

    private val bIdentUuid = "0198aaaa-7f01-7def-9001-000000010031"
    private val bMfaUuid = "0198aaaa-7f01-7def-9001-000000010032"

    // ---------- 测试实体辅助 ----------

    private fun systemFlow() = AuthnFlowEntity(
        id = flowId, uuid = "0198aaaa-7f01-7def-9001-000000010001", tenantId = 0, slug = flowSlug,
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

    private fun membershipResp(internalId: Long, tenantInternalId: Long, username: String) = MembershipResp(
        id = "membership-uuid-$internalId", internalId = internalId,
        tenantId = "tenant-uuid-$tenantInternalId", internalTenantId = tenantInternalId,
        spaceId = null, username = username, memberType = "STANDARD", status = 1, isPrimary = true,
        identityId = "identity-uuid-${internalId * 10}",
        createdAt = OffsetDateTime.now(), updatedAt = OffsetDateTime.now(),
    )

    // ---------- 装配辅助 ----------

    /**
     * 组装回填契约引擎。
     *
     * @param withMfaBinding 是否挂 mfa_validate binding（REQUIRE user.mfaEnabled）
     * @param mfaEnabled 注入策略评估的 user.mfaEnabled
     */
    /** 引擎 + 需事后断言的协作者（重复回填守卫要数 token 签发次数） */
    private class Fixture(val engine: FlowEngine, val tokenService: ITokenService)

    private fun engine(withMfaBinding: Boolean, mfaEnabled: Boolean): Fixture {
        val flowRepo = mock(AuthnFlowRepository::class.java)
        `when`(flowRepo.findSystemBySlug(flowSlug)).thenReturn(systemFlow())

        val appBindingRepo = mock(AuthnAppFlowBindingRepository::class.java)

        val stageBindingRepo = mock(AuthnFlowStageBindingRepository::class.java)
        `when`(stageBindingRepo.listByFlowOrdered(flowId)).thenReturn(
            buildList {
                add(stageBindingRow(bIdentId, bIdentUuid, stageIdentId, 10))
                if (withMfaBinding) add(stageBindingRow(bMfaId, bMfaUuid, stageMfaId, 20))
            }
        )

        val stageRepo = mock(AuthnStageRepository::class.java)
        `when`(stageRepo.findById(stageIdentId)).thenReturn(stage(stageIdentId, StageTypeEnum.IDENTIFICATION, "账密识别"))
        `when`(stageRepo.findById(stageMfaId)).thenReturn(stage(stageMfaId, StageTypeEnum.MFA_VALIDATE, "MFA 二次验证"))

        val policyBindingRepo = mock(AuthnFlowPolicyBindingRepository::class.java)
        `when`(policyBindingRepo.listByStageBinding(bIdentId)).thenReturn(emptyList())
        `when`(policyBindingRepo.listByStageBinding(bMfaId)).thenReturn(
            if (withMfaBinding) listOf(policyBindingRow(41L, bMfaId, policyMfaId)) else emptyList()
        )
        `when`(policyBindingRepo.listByFlow(flowId)).thenReturn(emptyList())

        val policyRepo = mock(AuthnPolicyRepository::class.java)
        `when`(policyRepo.findById(policyMfaId))
            .thenReturn(policy(policyMfaId, "内置-要求MFA", "REQUIRE", "user.mfaEnabled"))

        val mfaService = mock(IMfaService::class.java)
        `when`(mfaService.isMfaEnabled(anyLong())).thenReturn(mfaEnabled)
        // continuation 续步驱动用：任意 6 位码通过（形状照抄 FlowEngineFullFlowTest）
        `when`(mfaService.verifyMfaCode(anyLong(), anyString())).thenReturn(
            MfaVerifyResp.success(MfaTypeEnum.TOTP)
        )
        val mfaExecutor = MfaValidateStageExecutor(mfaService)

        val membershipBaseService = mock(IMembershipBaseService::class.java)
        `when`(membershipBaseService.getById(77L)).thenReturn(membershipResp(77L, 1L, "alice"))

        val tenantService = mock(ITenantBaseService::class.java)
        `when`(tenantService.getById(1L)).thenReturn(
            TenantResp(internalId = 1L, id = "tenant-uuid-1", code = "acme", name = "Acme", status = 1)
        )

        val tokenService = mock(ITokenService::class.java)
        `when`(
            tokenService.generateToken(anyLong(), anyString(), anyString(), anyLong(), anyString(), anyString(), any(), any())
        ).thenReturn(AuthTokenResp(accessToken = "access-token-1", tokenType = "Bearer", expiresIn = 3600L))

        return Fixture(
            engine = FlowEngine(
                store = store,
                bindingLoader = FlowBindingLoader(stageBindingRepo, stageRepo, policyBindingRepo, policyRepo),
                resolver = FlowResolver(flowRepo, appBindingRepo) { null },
                executors = mapOf(StageTypeEnum.MFA_VALIDATE to mfaExecutor),
                policyEvaluator = FlowPolicyEvaluator(),
                membershipBaseService = membershipBaseService,
                tenantService = tenantService,
                mfaService = mfaService,
                tokenService = tokenService,
                eventPublisher = mock(ApplicationEventPublisher::class.java),
                props = FlowEngineProperties(),
                loginAttemptTracker = mock(RedisLoginAttemptTracker::class.java),
                loginAttemptService = mock(ILoginAttemptService::class.java),
                loginSecurityProperties = LoginSecurityProperties(),
                loginOptionsPort = FlowLoginOptionsPort { FlowLoginMethodAvailability() },
            ),
            tokenService = tokenService,
        )
    }

    private fun startReq() = FlowInstanceCreateReq(flowSlug = flowSlug)

    // ---------- 1. 无 MFA binding → COMPLETED（一次性下发 token） ----------

    @Test
    fun `backfill with no mfa binding returns completed flow`() {
        val f = engine(withMfaBinding = false, mfaEnabled = false).engine

        val started = f.start(startReq())
        assertEquals("PENDING", started.state)

        // 社交/QR/Passkey 在外部端点验证通过后回填主因子证据（membership 内部 id 口径）
        val completed = f.recordPrimaryFactor(started.flowToken, 77L, 77L)

        assertEquals("COMPLETED", completed.state)
        assertNotNull(completed.result, "完成态必须一次性下发登录 token")
        assertTrue(completed.result?.accessToken?.isNotBlank() == true)
        assertEquals("acme", completed.tenant?.code)
        assertTrue(completed.passedEvidence.contains(AuthnEvidenceEnum.PRIMARY_FACTOR_PASSED.name))
    }

    // ---------- 2. MFA REQUIRE 命中 → PENDING continuation（MFA_VALIDATE） ----------

    @Test
    fun `backfill with mfa requirement returns pending continuation`() {
        val f = engine(withMfaBinding = true, mfaEnabled = true).engine

        val started = f.start(startReq())
        val continued = f.recordPrimaryFactor(started.flowToken, 77L, 77L)

        assertEquals("PENDING", continued.state, "命中 MFA REQUIRE 时返回 continuation 而非 token")
        assertEquals(
            StageTypeEnum.MFA_VALIDATE.name,
            continued.currentStage?.stageType,
            "当前步骤必须是 MFA_VALIDATE",
        )
        assertTrue(continued.result == null, "continuation 不得提前下发 token")
        assertTrue(continued.passedEvidence.contains(AuthnEvidenceEnum.PRIMARY_FACTOR_PASSED.name))

        // continuation 可继续驱动：验码后 COMPLETED
        val completed = f.executeStage(
            continued.flowToken, continued.currentStage?.bindingUuid ?: "", StageExecuteReq(code = "654321")
        )
        assertEquals("COMPLETED", completed.state)
        assertTrue(completed.result?.accessToken?.isNotBlank() == true)
    }

    // ---------- 3. 未知 / 已过期 token → FLOW_SESSION_EXPIRED ----------

    @Test
    fun `backfill with unknown token throws flow session expired`() {
        val f = engine(withMfaBinding = true, mfaEnabled = true).engine

        val ex = assertThrows<ProblemException> {
            f.recordPrimaryFactor("unknown-or-expired-flow-token", 77L, 77L)
        }
        assertEquals(ErrorCodeEnum.FLOW_SESSION_EXPIRED.problemCode, ex.code)
    }

    // ---------- 4. 重复回填守卫（修复轮 1 H2）：重放端点不得二次推进/二次签发 ----------

    @Test
    fun `backfill replay throws stage invalid and issues no second token`() {
        val fixture = engine(withMfaBinding = false, mfaEnabled = false)

        val started = fixture.engine.start(startReq())
        val completed = fixture.engine.recordPrimaryFactor(started.flowToken, 77L, 77L)
        assertEquals("COMPLETED", completed.state)

        // 同一 flow_token 重放端点：守卫拒绝，不二次推进、不二次签发
        val ex = assertThrows<ProblemException> {
            fixture.engine.recordPrimaryFactor(started.flowToken, 77L, 77L)
        }
        assertEquals(ErrorCodeEnum.FLOW_STAGE_INVALID.problemCode, ex.code)
        verify(fixture.tokenService, times(1)).generateToken(anyLong(), anyString(), anyString(), anyLong(), anyString(), anyString(), any(), any())

        // PENDING 会话重放同样拒绝（守卫在推进之前，会话不被破坏）
        val fixture2 = engine(withMfaBinding = true, mfaEnabled = true)
        val started2 = fixture2.engine.start(startReq())
        val continued = fixture2.engine.recordPrimaryFactor(started2.flowToken, 77L, 77L)
        assertEquals(StageTypeEnum.MFA_VALIDATE.name, continued.currentStage?.stageType)
        val ex2 = assertThrows<ProblemException> {
            fixture2.engine.recordPrimaryFactor(started2.flowToken, 77L, 77L)
        }
        assertEquals(ErrorCodeEnum.FLOW_STAGE_INVALID.problemCode, ex2.code)
        // continuation 未被破坏：验码仍可走完
        val finished = fixture2.engine.executeStage(
            continued.flowToken, continued.currentStage?.bindingUuid ?: "", StageExecuteReq(code = "654321")
        )
        assertEquals("COMPLETED", finished.state)
    }
}
