package net.uiam.authn.flow.service

import java.time.LocalDateTime
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.anyLong
import org.mockito.Mockito.anyString
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.flow.domain.entity.AuthnAppFlowBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowPolicyBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowStageBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnPolicyEntity
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.req.BindAppFlowReq
import net.uiam.authn.flow.domain.req.BindPolicyReq
import net.uiam.authn.flow.domain.req.BindStageReq
import net.uiam.authn.flow.domain.req.CreateFlowReq
import net.uiam.authn.flow.domain.req.CreatePolicyReq
import net.uiam.authn.flow.domain.req.CreateStageReq
import net.uiam.authn.flow.domain.resp.FlowResp
import net.uiam.authn.flow.policy.FlowPolicyEvaluator
import net.uiam.authn.flow.repository.AuthnAppFlowBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowPolicyBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowRepository
import net.uiam.authn.flow.repository.AuthnFlowStageBindingRepository
import net.uiam.authn.flow.repository.AuthnPolicyRepository
import net.uiam.authn.flow.repository.AuthnStageRepository
import net.uiam.authn.flow.service.impl.FlowAdminServiceImpl
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.repository.SpaceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * FlowAdminService 服务层校验测试（task-12，brief Step 1 六例）。
 *
 * 覆盖管理面写路径的服务端约束：
 * - slug 租户内唯一——含软删行预检（Task 5 裁决：uk(tenant_id, slug) 不含
 *   deleted_at，服务层先行拦截，不许撞 DB 约束裸 500）；
 * - 系统内置 flow（system=true）禁改禁删（租户自建同名 shadow flow 属合法）；
 * - 绑定校验：stage 存在且同租户、order_num 空闲、policy 挂载目标
 *   flow / stageBinding 二选一（spec §四 ck 恰一的服务层前置）；
 * - validateCondition 委托 Task 7 评估器透传错误列表。
 *
 * fakes 形态：仓储/评估器全 mock（Mockito），RequestContext 注入租户上下文。
 */
class FlowAdminServiceTest {

    private val flowRepo = mock(AuthnFlowRepository::class.java)
    private val stageRepo = mock(AuthnStageRepository::class.java)
    private val policyRepo = mock(AuthnPolicyRepository::class.java)
    private val stageBindingRepo = mock(AuthnFlowStageBindingRepository::class.java)
    private val policyBindingRepo = mock(AuthnFlowPolicyBindingRepository::class.java)
    private val appBindingRepo = mock(AuthnAppFlowBindingRepository::class.java)
    private val spaceRepo = mock(SpaceRepository::class.java)
    private val applicationRepo = mock(ApplicationRepository::class.java)
    private val evaluator = mock(FlowPolicyEvaluator::class.java)

    private val service = FlowAdminServiceImpl(
        flowRepository = flowRepo,
        stageRepository = stageRepo,
        policyRepository = policyRepo,
        stageBindingRepository = stageBindingRepo,
        policyBindingRepository = policyBindingRepo,
        appBindingRepository = appBindingRepo,
        spaceRepository = spaceRepo,
        applicationRepository = applicationRepo,
        conditionEvaluator = evaluator,
    )

    @BeforeTest
    fun setUp() {
        RequestContext.setTenant(1001L, "tenant-a")
    }

    @AfterTest
    fun tearDown() {
        RequestContext.clear()
    }

    // ---------- 测试实体辅助 ----------

    private fun flowEntity(
        slug: String = "login",
        system: Boolean = false,
        deletedAt: LocalDateTime? = null,
        tenantId: Long = 1001L,
        uuid: String = "flow-uuid-1",
        id: Long = 11L,
    ) = AuthnFlowEntity(
        id = id, uuid = uuid, tenantId = tenantId, slug = slug,
        name = "登录流程", designation = "AUTHENTICATION", enabled = true,
        system = system, deletedAt = deletedAt,
    )

    private fun stageEntity(id: Long = 21L, uuid: String = "stage-uuid-1", tenantId: Long = 1001L) = AuthnStageEntity(
        id = id, uuid = uuid, tenantId = tenantId, name = "账密确认",
        stageType = "IDENTIFICATION", enabled = true,
    )

    private fun policyEntity(tenantId: Long = 1001L, uuid: String = "policy-uuid-1") = AuthnPolicyEntity(
        id = 41L, uuid = uuid, tenantId = tenantId, name = "要求MFA",
        mode = "REQUIRE", condition = "user.mfaEnabled", enabled = true,
    )

    private fun appEntity(tenantId: Long = 1001L) = ApplicationEntity(
        id = 51L, uuid = "app-uuid", tenantId = tenantId, name = "演示应用",
    )

    private fun stageBinding(orderNum: Int) = AuthnFlowStageBindingEntity(
        id = 31L, uuid = "binding-uuid-$orderNum", tenantId = 1001L,
        flowId = 11L, stageId = 21L, orderNum = orderNum,
    )

    // 原生 Mockito 的 any() 在 Kotlin 非空参数位返回 null 会触发 NPE——
    // 沿用仓内 `any(X::class.java) ?: instance` 惯例（QrLoginControllerTest 同款）
    private fun anyFlow(): AuthnFlowEntity = any(AuthnFlowEntity::class.java) ?: AuthnFlowEntity()

    private fun anyStageBinding(): AuthnFlowStageBindingEntity =
        any(AuthnFlowStageBindingEntity::class.java) ?: AuthnFlowStageBindingEntity()

    private fun anyPolicyBinding(): AuthnFlowPolicyBindingEntity =
        any(AuthnFlowPolicyBindingEntity::class.java) ?: AuthnFlowPolicyBindingEntity()

    private fun anyStage(): AuthnStageEntity = any(AuthnStageEntity::class.java) ?: AuthnStageEntity(stageType = "")

    private fun anyPolicy(): AuthnPolicyEntity = any(AuthnPolicyEntity::class.java) ?: AuthnPolicyEntity()

    private fun anyAppBinding(): AuthnAppFlowBindingEntity =
        any(AuthnAppFlowBindingEntity::class.java) ?: AuthnAppFlowBindingEntity(flowSlug = "")

    // ---------- brief 六例 ----------

    @Test
    fun `create flow rejects duplicate slug in tenant`() {
        // 活跃同 slug → VALIDATION_ERROR，不落库
        `when`(flowRepo.findByTenantAndSlugAny(1001L, "login")).thenReturn(flowEntity())
        val ex = assertFailsWith<ProblemException> {
            service.createFlow(CreateFlowReq(name = "登录流程", slug = "login"))
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex.code)
        verify(flowRepo, never()).insert(anyFlow())

        // 软删同 slug → 同样拦截（Task 5 裁决：uk(tenant_id, slug) 不含 deleted_at，
        // 服务层预检报"历史流程占用"，不许撞 DB 约束裸 500）
        `when`(flowRepo.findByTenantAndSlugAny(1001L, "archived"))
            .thenReturn(flowEntity(slug = "archived", deletedAt = LocalDateTime.now()))
        val ex2 = assertFailsWith<ProblemException> {
            service.createFlow(CreateFlowReq(name = "新流程", slug = "archived"))
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex2.code)
        assertTrue(ex2.message.orEmpty().contains("历史流程"), "软删 slug 冲突须提示历史占用: ${ex2.message}")
        verify(flowRepo, never()).insert(anyFlow())
    }

    @Test
    fun `update or delete system flow forbidden`() {
        `when`(flowRepo.findByUuid("flow-uuid-1")).thenReturn(flowEntity(system = true))
        val req = CreateFlowReq(name = "改名", slug = "login")
        val ex = assertFailsWith<ProblemException> { service.updateFlow("flow-uuid-1", req) }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex.code)
        assertEquals("系统内置流程不可修改", ex.message)
        verify(flowRepo, never()).update(anyFlow())
    }

    @Test
    fun `bind stage requires owned stage and free order`() {
        `when`(flowRepo.findByUuid("flow-uuid-1")).thenReturn(flowEntity())

        // stage 不存在（他租户/已删同样查不到）→ 404 语义错误
        `when`(stageRepo.findByUuid("missing")).thenReturn(null)
        val ex1 = assertFailsWith<ProblemException> {
            service.bindStage("flow-uuid-1", BindStageReq(stageUuid = "missing", orderNum = 1))
        }
        assertEquals(ErrorCodeEnum.RESOURCE_NOT_FOUND.problemCode, ex1.code)
        verify(stageBindingRepo, never()).insert(anyStageBinding())

        // order_num 已占用 → VALIDATION_ERROR
        `when`(stageRepo.findByUuid("stage-uuid-1")).thenReturn(stageEntity())
        `when`(stageBindingRepo.listByFlowOrdered(11L)).thenReturn(listOf(stageBinding(orderNum = 1)))
        val ex2 = assertFailsWith<ProblemException> {
            service.bindStage("flow-uuid-1", BindStageReq(stageUuid = "stage-uuid-1", orderNum = 1))
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex2.code)
        verify(stageBindingRepo, never()).insert(anyStageBinding())
    }

    @Test
    fun `bind policy requires flow-or-stage-binding target`() {
        // 两者都空 → VALIDATION_ERROR（spec §四 ck 恰一在服务层校验）
        val ex = assertFailsWith<ProblemException> {
            service.bindPolicy(flowUuid = null, stageBindingUuid = null, req = BindPolicyReq(policyUuid = "policy-uuid-1"))
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex.code)
        verify(policyBindingRepo, never()).insert(anyPolicyBinding())

        // 正向：flow 级挂载（flowId 置位、stageBindingId 为空）落库
        `when`(flowRepo.findByUuid("flow-uuid-1")).thenReturn(flowEntity())
        `when`(policyRepo.findByUuid("policy-uuid-1")).thenReturn(policyEntity())
        service.bindPolicy(flowUuid = "flow-uuid-1", stageBindingUuid = null, req = BindPolicyReq(policyUuid = "policy-uuid-1"))
        val captor = ArgumentCaptor.forClass(AuthnFlowPolicyBindingEntity::class.java)
        // capture() 返回 null 须用普通实例兜底；不能再用 anyPolicyBinding()（会重复注册 matcher）
        verify(policyBindingRepo).insert(captor.capture() ?: AuthnFlowPolicyBindingEntity())
        assertEquals(11L, captor.value.flowId)
        assertEquals(null, captor.value.stageBindingId)
        assertEquals(41L, captor.value.policyId)
    }

    @Test
    fun `delete system flow forbidden`() {
        `when`(flowRepo.findByUuid("flow-uuid-1")).thenReturn(flowEntity(system = true))
        val ex = assertFailsWith<ProblemException> { service.deleteFlow("flow-uuid-1") }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex.code)
        assertEquals("系统内置流程不可删除", ex.message)
        verify(flowRepo, never()).softDelete(anyLong())

        // 正向：租户自建 flow 可删，且挂载点级联清理（绑定仓储 KDoc 契约：
        // "挂载点删除时由服务层级联清理"）
        `when`(flowRepo.findByUuid("flow-uuid-2"))
            .thenReturn(flowEntity(slug = "custom", deletedAt = null).also { it.id = 12L; it.uuid = "flow-uuid-2" })
        `when`(stageBindingRepo.listByFlowOrdered(12L)).thenReturn(listOf(stageBinding(orderNum = 1)))
        service.deleteFlow("flow-uuid-2")
        verify(flowRepo).softDelete(12L)
        verify(stageBindingRepo).deleteByFlow(12L)
        verify(policyBindingRepo).deleteByFlow(12L)
        verify(policyBindingRepo).deleteByStageBinding(31L)
    }

    @Test
    fun `validateCondition delegates to evaluator`() {
        `when`(evaluator.validateCondition("user.mfaEnabled ==")).thenReturn(listOf("条件表达式非法"))
        assertEquals(listOf("条件表达式非法"), service.validateCondition("user.mfaEnabled =="))
        verify(evaluator).validateCondition("user.mfaEnabled ==")
    }

    // ---------- 修复轮 M1：tenant_id=0 种子行守卫（stage/policy 无 system 列） ----------

    @Test
    fun `system tenant rows reject update and delete`() {
        `when`(stageRepo.findByUuid("sys-stage")).thenReturn(stageEntity(tenantId = 0L, uuid = "sys-stage"))
        val ex1 = assertFailsWith<ProblemException> {
            service.updateStage("sys-stage", CreateStageReq(name = "x", stageType = "IDENTIFICATION"))
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex1.code)
        assertTrue(ex1.message.orEmpty().contains("系统内置"), "须提示系统内置: ${ex1.message}")
        val ex2 = assertFailsWith<ProblemException> { service.deleteStage("sys-stage") }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex2.code)
        verify(stageRepo, never()).update(anyStage())
        verify(stageRepo, never()).softDelete(anyLong())

        `when`(policyRepo.findByUuid("sys-policy")).thenReturn(policyEntity(tenantId = 0L, uuid = "sys-policy"))
        val ex3 = assertFailsWith<ProblemException> {
            service.updatePolicy("sys-policy", CreatePolicyReq(name = "x"))
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex3.code)
        val ex4 = assertFailsWith<ProblemException> { service.deletePolicy("sys-policy") }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex4.code)
        verify(policyRepo, never()).update(anyPolicy())
        verify(policyRepo, never()).softDelete(anyLong())
    }

    @Test
    fun `bindings must not target system rows`() {
        // bindStage：系统内置 flow（tenant_id=0）不可改绑定
        `when`(flowRepo.findByUuid("sys-flow"))
            .thenReturn(flowEntity(tenantId = 0L, system = true, uuid = "sys-flow", id = 15L, slug = "default-authentication"))
        `when`(stageRepo.findByUuid("stage-uuid-1")).thenReturn(stageEntity())
        val ex = assertFailsWith<ProblemException> {
            service.bindStage("sys-flow", BindStageReq(stageUuid = "stage-uuid-1", orderNum = 1))
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex.code)
        verify(stageBindingRepo, never()).insert(anyStageBinding())

        // bindStage：系统内置 stage（种子行 tenant_id=0）不可指向
        `when`(flowRepo.findByUuid("flow-uuid-1")).thenReturn(flowEntity())
        `when`(stageRepo.findByUuid("sys-stage")).thenReturn(stageEntity(tenantId = 0L, uuid = "sys-stage"))
        val ex2 = assertFailsWith<ProblemException> {
            service.bindStage("flow-uuid-1", BindStageReq(stageUuid = "sys-stage", orderNum = 1))
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex2.code)
        verify(stageBindingRepo, never()).insert(anyStageBinding())

        // bindPolicy：系统内置 policy（种子行 tenant_id=0）不可挂载
        `when`(policyRepo.findByUuid("sys-policy")).thenReturn(policyEntity(tenantId = 0L, uuid = "sys-policy"))
        val ex3 = assertFailsWith<ProblemException> {
            service.bindPolicy("flow-uuid-1", null, BindPolicyReq(policyUuid = "sys-policy"))
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex3.code)
        verify(policyBindingRepo, never()).insert(anyPolicyBinding())

        // unbindPolicy：系统内置 flow 不可改绑定（绑定操作同理）
        val ex4 = assertFailsWith<ProblemException> {
            service.unbindPolicy("sys-flow", "policy-uuid-1", null)
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex4.code)
    }

    // ---------- 修复轮 SPEC-GAP：应用↔flow 绑定（spec §五 解析链第 2 步） ----------

    @Test
    fun `bind app flow upserts binding with resolvable flow`() {
        `when`(applicationRepo.findAppByUuid("app-uuid")).thenReturn(appEntity())
        `when`(flowRepo.findByTenantAndSlug(1001L, "login")).thenReturn(flowEntity())
        val resp = service.bindAppFlow(BindAppFlowReq(appUuid = "app-uuid", flowSlug = "login"))
        assertEquals("login", resp.slug)
        // upsert：先物理删旧行再插新行（uk(application_id, designation)）
        verify(appBindingRepo).deleteByApplication(51L, "AUTHENTICATION")
        val captor = ArgumentCaptor.forClass(AuthnAppFlowBindingEntity::class.java)
        verify(appBindingRepo).insert(captor.capture() ?: AuthnAppFlowBindingEntity(flowSlug = ""))
        assertEquals(51L, captor.value.applicationId)
        assertEquals(1001L, captor.value.tenantId)
        assertEquals("login", captor.value.flowSlug)
    }

    @Test
    fun `bind app flow falls back to system flow and rejects unreachable slug`() {
        `when`(applicationRepo.findAppByUuid("app-uuid")).thenReturn(appEntity())

        // 先验证拒绝路径（此时尚无任何写入）：
        // 无效 slug（应用租户内 + 系统回退均不可达）→ FLOW_NOT_FOUND
        `when`(flowRepo.findByTenantAndSlug(1001L, "ghost")).thenReturn(null)
        `when`(flowRepo.findSystemBySlug("ghost")).thenReturn(null)
        val ex = assertFailsWith<ProblemException> {
            service.bindAppFlow(BindAppFlowReq(appUuid = "app-uuid", flowSlug = "ghost"))
        }
        assertEquals(ErrorCodeEnum.FLOW_NOT_FOUND.problemCode, ex.code)

        // 跨租户 slug（只存在于他租户 2002）→ 同样拒绝
        `when`(flowRepo.findByTenantAndSlug(1001L, "other-tenant-flow")).thenReturn(null)
        `when`(flowRepo.findSystemBySlug("other-tenant-flow")).thenReturn(null)
        `when`(flowRepo.findByTenantAndSlug(2002L, "other-tenant-flow"))
            .thenReturn(flowEntity(slug = "other-tenant-flow", tenantId = 2002L, uuid = "flow-uuid-9", id = 19L))
        val ex2 = assertFailsWith<ProblemException> {
            service.bindAppFlow(BindAppFlowReq(appUuid = "app-uuid", flowSlug = "other-tenant-flow"))
        }
        assertEquals(ErrorCodeEnum.FLOW_NOT_FOUND.problemCode, ex2.code)
        verify(appBindingRepo, never()).insert(anyAppBinding())

        // 再验证系统内置回退可达（tenant 0）→ 允许绑定
        `when`(flowRepo.findByTenantAndSlug(1001L, "default-authentication")).thenReturn(null)
        `when`(flowRepo.findSystemBySlug("default-authentication"))
            .thenReturn(flowEntity(slug = "default-authentication", system = true, tenantId = 0L))
        val resp = service.bindAppFlow(BindAppFlowReq(appUuid = "app-uuid", flowSlug = "default-authentication"))
        assertEquals("default-authentication", resp.slug)
        assertTrue(resp.system)
    }

    @Test
    fun `unbind app flow removes binding and rejects missing or foreign app`() {
        // 应用不存在
        `when`(applicationRepo.findAppByUuid("missing")).thenReturn(null)
        val ex0 = assertFailsWith<ProblemException> { service.unbindAppFlow("missing", "AUTHENTICATION") }
        assertEquals(ErrorCodeEnum.RESOURCE_NOT_FOUND.problemCode, ex0.code)

        // 正常解绑（物理删除）
        `when`(applicationRepo.findAppByUuid("app-uuid")).thenReturn(appEntity())
        `when`(appBindingRepo.findByApplication(51L, "AUTHENTICATION")).thenReturn(
            AuthnAppFlowBindingEntity(
                id = 71L, uuid = "afb-1", tenantId = 1001L, applicationId = 51L,
                designation = "AUTHENTICATION", flowSlug = "login",
            )
        )
        service.unbindAppFlow("app-uuid", "AUTHENTICATION")
        verify(appBindingRepo).deleteByApplication(51L, "AUTHENTICATION")

        // 绑定不存在 → 404
        `when`(appBindingRepo.findByApplication(51L, "AUTHENTICATION")).thenReturn(null)
        val ex = assertFailsWith<ProblemException> { service.unbindAppFlow("app-uuid", "AUTHENTICATION") }
        assertEquals(ErrorCodeEnum.RESOURCE_NOT_FOUND.problemCode, ex.code)

        // 跨租户应用（系统上下文可见他租户应用）→ 拒绝
        `when`(applicationRepo.findAppByUuid("app-uuid")).thenReturn(appEntity(tenantId = 2002L))
        val ex2 = assertFailsWith<ProblemException> { service.unbindAppFlow("app-uuid", "AUTHENTICATION") }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, ex2.code)
        // 全程仅"正常解绑"那一次物理删除（绑定缺失/跨租户拒绝均不得触发删除）
        verify(appBindingRepo, times(1)).deleteByApplication(anyLong(), anyString())
    }

    // ---------- 修复轮 L3：policy binding 解绑 ----------

    @Test
    fun `unbind policy removes mounted policy binding`() {
        `when`(flowRepo.findByUuid("flow-uuid-1")).thenReturn(flowEntity())
        `when`(policyRepo.findByUuid("policy-uuid-1")).thenReturn(policyEntity())

        // flow 级解绑（物理删除，定向到 policy）
        `when`(policyBindingRepo.listByFlow(11L)).thenReturn(
            listOf(AuthnFlowPolicyBindingEntity(id = 61L, uuid = "pb-1", tenantId = 1001L, flowId = 11L, policyId = 41L))
        )
        service.unbindPolicy("flow-uuid-1", "policy-uuid-1", null)
        verify(policyBindingRepo).deleteByFlowAndPolicy(11L, 41L)

        // binding 级解绑（stage_binding_uuid 须属于该 flow）
        `when`(stageBindingRepo.listByFlowOrdered(11L)).thenReturn(listOf(stageBinding(orderNum = 1)))
        `when`(policyBindingRepo.listByStageBinding(31L)).thenReturn(
            listOf(AuthnFlowPolicyBindingEntity(id = 62L, uuid = "pb-2", tenantId = 1001L, stageBindingId = 31L, policyId = 41L))
        )
        service.unbindPolicy("flow-uuid-1", "policy-uuid-1", "binding-uuid-1")
        verify(policyBindingRepo).deleteByStageBindingAndPolicy(31L, 41L)

        // 未挂载该策略 → 404
        `when`(policyBindingRepo.listByFlow(11L)).thenReturn(emptyList())
        val ex = assertFailsWith<ProblemException> { service.unbindPolicy("flow-uuid-1", "policy-uuid-1", null) }
        assertEquals(ErrorCodeEnum.RESOURCE_NOT_FOUND.problemCode, ex.code)
    }
}
