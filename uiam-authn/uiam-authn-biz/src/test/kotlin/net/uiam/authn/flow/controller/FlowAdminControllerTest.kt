package net.uiam.authn.flow.controller

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.annotation.Audited
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authn.flow.domain.req.BindAppFlowReq
import net.uiam.authn.flow.domain.req.BindPolicyReq
import net.uiam.authn.flow.domain.req.BindStageReq
import net.uiam.authn.flow.domain.req.CreateFlowReq
import net.uiam.authn.flow.domain.req.CreatePolicyReq
import net.uiam.authn.flow.domain.req.CreateStageReq
import net.uiam.authn.flow.domain.resp.FlowResp
import net.uiam.authn.flow.domain.resp.PolicyResp
import net.uiam.authn.flow.domain.resp.StageResp
import net.uiam.authn.flow.service.IFlowAdminService
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.reflect.full.findAnnotation
import kotlin.reflect.full.memberFunctions

/**
 * 管理面三控制器测试（task-12）：flows / stages / policies 端点对
 * [IFlowAdminService] 的委托正确性（参数透传 + 返回透传）+ 管理面守卫——
 *
 * 与执行面 [FlowInstanceController] 相反，管理面端点**必须**带
 * `@RequiresPermission("authn-flow:manage")`（写路径）与 `@Audited`（全路径），
 * 反射断言防漂移；三个 @RestController bean 名必须互异（bean 名区分惯例）。
 */
class FlowAdminControllerTest {

    private val service = mock(IFlowAdminService::class.java)
    private val flowController = AuthnFlowAdminController(service)
    private val stageController = AuthnStageAdminController(service)
    private val policyController = AuthnPolicyAdminController(service)
    private val appBindingController = AuthnAppFlowBindingController(service)

    // ---------- flow 委托 ----------

    @Test
    fun `flow endpoints delegate to service`() {
        val req = CreateFlowReq(name = "登录流程", slug = "login")
        val resp = FlowResp(uuid = "f1", slug = "login", name = "登录流程")
        `when`(service.createFlow(req)).thenReturn(resp)
        assertEquals(resp, flowController.create(req))

        `when`(service.getFlow("f1")).thenReturn(resp)
        assertEquals(resp, flowController.get("f1"))

        `when`(service.listFlows("登", 2, 10)).thenReturn(PageResult.of(listOf(resp), 1, 2, 10))
        val page = flowController.list(q = "登", page = 2, size = 10)
        assertEquals(1, page.data.size)
        assertEquals(2L, page.pagination.page)

        `when`(service.updateFlow("f1", req)).thenReturn(resp)
        assertEquals(resp, flowController.update("f1", req))

        `when`(service.deleteFlow("f1")).thenReturn(resp)
        assertEquals(resp, flowController.delete("f1"))

        val bindStage = BindStageReq(stageUuid = "s1", orderNum = 1)
        `when`(service.bindStage("f1", bindStage)).thenReturn(resp)
        assertEquals(resp, flowController.bindStage("f1", bindStage))

        val bindPolicy = BindPolicyReq(policyUuid = "p1")
        val policyResp = PolicyResp(uuid = "p1", name = "要求MFA")
        `when`(service.bindPolicy("f1", null, bindPolicy)).thenReturn(policyResp)
        assertEquals(policyResp, flowController.bindPolicy("f1", bindPolicy))

        // L3 解绑：flow 级 / binding 级
        flowController.unbindPolicy("f1", "p1", null)
        flowController.unbindPolicy("f1", "p1", "stage-binding-uuid")
        verify(service).unbindPolicy("f1", "p1", null)
        verify(service).unbindPolicy("f1", "p1", "stage-binding-uuid")
    }

    @Test
    fun `flow get throws not found when service returns null`() {
        `when`(service.getFlow("missing")).thenReturn(null)
        val ex = assertFailsWith<ProblemException> { flowController.get("missing") }
        assertEquals(ErrorCodeEnum.FLOW_NOT_FOUND.problemCode, ex.code)
    }

    // ---------- stage 委托 ----------

    @Test
    fun `stage endpoints delegate to service`() {
        val req = CreateStageReq(name = "账密确认", stageType = "IDENTIFICATION")
        val resp = StageResp(uuid = "s1", name = "账密确认", stageType = "IDENTIFICATION")
        `when`(service.createStage(req)).thenReturn(resp)
        assertEquals(resp, stageController.create(req))

        `when`(service.getStage("s1")).thenReturn(resp)
        assertEquals(resp, stageController.get("s1"))

        `when`(service.listStages(null, 1, 20)).thenReturn(PageResult.of(listOf(resp), 1, 1, 20))
        assertEquals(1, stageController.list(q = null, page = 1, size = 20).data.size)

        `when`(service.updateStage("s1", req)).thenReturn(resp)
        assertEquals(resp, stageController.update("s1", req))

        `when`(service.deleteStage("s1")).thenReturn(resp)
        assertEquals(resp, stageController.delete("s1"))
    }

    @Test
    fun `stage get throws not found when service returns null`() {
        `when`(service.getStage("missing")).thenReturn(null)
        val ex = assertFailsWith<ProblemException> { stageController.get("missing") }
        assertEquals(ErrorCodeEnum.RESOURCE_NOT_FOUND.problemCode, ex.code)
    }

    // ---------- policy 委托 ----------

    @Test
    fun `policy endpoints delegate to service`() {
        val req = CreatePolicyReq(name = "要求MFA", mode = "REQUIRE", condition = "user.mfaEnabled")
        val resp = PolicyResp(uuid = "p1", name = "要求MFA", mode = "REQUIRE")
        `when`(service.createPolicy(req)).thenReturn(resp)
        assertEquals(resp, policyController.create(req))

        `when`(service.getPolicy("p1")).thenReturn(resp)
        assertEquals(resp, policyController.get("p1"))

        `when`(service.listPolicies(null, 1, 20)).thenReturn(PageResult.of(listOf(resp), 1, 1, 20))
        assertEquals(1, policyController.list(q = null, page = 1, size = 20).data.size)

        `when`(service.updatePolicy("p1", req)).thenReturn(resp)
        assertEquals(resp, policyController.update("p1", req))

        `when`(service.deletePolicy("p1")).thenReturn(resp)
        assertEquals(resp, policyController.delete("p1"))

        `when`(service.validateCondition("user.mfaEnabled ==")).thenReturn(listOf("非法"))
        val verdict = policyController.validate(mapOf("condition" to "user.mfaEnabled =="))
        assertEquals(false, verdict["valid"])
    }

    @Test
    fun `policy get throws not found when service returns null`() {
        `when`(service.getPolicy("missing")).thenReturn(null)
        val ex = assertFailsWith<ProblemException> { policyController.get("missing") }
        assertEquals(ErrorCodeEnum.RESOURCE_NOT_FOUND.problemCode, ex.code)
    }

    // ---------- 应用↔flow 绑定委托（SPEC-GAP） ----------

    @Test
    fun `app flow binding endpoints delegate to service`() {
        val req = BindAppFlowReq(appUuid = "app-uuid", flowSlug = "login")
        val resp = FlowResp(uuid = "f1", slug = "login", name = "登录流程")
        `when`(service.bindAppFlow(req)).thenReturn(resp)
        assertEquals(resp, appBindingController.bind(req))

        appBindingController.unbind("app-uuid", "AUTHENTICATION")
        verify(service).unbindAppFlow("app-uuid", "AUTHENTICATION")
    }

    // ---------- 管理面守卫（注解反射） ----------

    @Test
    fun `write endpoints require authn-flow manage permission and all endpoints audited`() {
        val controllers = listOf(flowController, stageController, policyController, appBindingController)
        for (controller in controllers) {
            val type = controller::class
            val endpoints = type.memberFunctions.filter { fn ->
                fn.annotations.any { it is GetMapping || it is PostMapping || it is PutMapping || it is DeleteMapping }
            }
            assertTrue(endpoints.isNotEmpty(), "${type.simpleName} 应有端点")
            for (fn in endpoints) {
                assertTrue(
                    fn.findAnnotation<Audited>() != null,
                    "${type.simpleName}#${fn.name} 端点须 @Audited",
                )
                val isWrite = fn.annotations.any { it is PostMapping || it is PutMapping || it is DeleteMapping }
                val perm = fn.findAnnotation<RequiresPermission>()
                if (isWrite && fn.name != "validate") {
                    // validate 是 dry-run 校验（POST /validation），同 AbacPolicyController
                    // 惯例不带方法级鉴权，故豁免
                    assertTrue(
                        perm != null && "authn-flow:manage" in perm.value,
                        "${type.simpleName}#${fn.name} 写端点须 @RequiresPermission(\"authn-flow:manage\")",
                    )
                }
            }
        }
    }

    @Test
    fun `controller bean names are distinct`() {
        val names = listOf(
            AuthnFlowAdminController::class,
            AuthnStageAdminController::class,
            AuthnPolicyAdminController::class,
            AuthnAppFlowBindingController::class,
        ).map { it.findAnnotation<RestController>()?.value ?: "" }
        assertTrue(names.none { it.isBlank() }, "管理面控制器须显式 bean 名: $names")
        assertEquals(names.size, names.toSet().size, "bean 名须互异: $names")
    }
}
