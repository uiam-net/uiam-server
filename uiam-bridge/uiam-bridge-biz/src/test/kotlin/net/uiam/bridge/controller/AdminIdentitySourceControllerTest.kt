package net.uiam.bridge.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.http.MediaType
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.bridge.domain.enums.BridgeSyncTaskStatus
import net.uiam.bridge.domain.enums.BridgeSyncTriggerType
import net.uiam.bridge.domain.req.SovereigntyTransitionReq
import net.uiam.bridge.domain.resp.BridgeSyncTaskResp
import net.uiam.bridge.service.IBridgeSourceLifecycleService
import net.uiam.bridge.service.IBridgeSyncTaskService
import net.uiam.bridge.service.IdentitySourceRespAssembler
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.domain.resp.IdentitySourceResp
import net.uiam.core.domain.resp.IdentitySourceSidecarCredentialsResp
import net.uiam.core.exception.UiamProblemCodes
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.service.identity.IIdentitySourceService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice
import tools.jackson.databind.json.JsonMapper
import java.time.OffsetDateTime

/**
 * AdminIdentitySourceController 契约测试（standalone MockMvc + 统一错误出口）：
 *
 * - POST 创建 sidecar 源 → 201 + snake_case wire + 一次性 sidecar 凭据（内部雪花 id 不出网）；
 * - GET 未知源 → 404 problem+json `identity_source_not_found`；
 * - 同步任务端点：POST /{uuid}/sync-tasks → 201（手动触发）、GET /{uuid}/sync-tasks[/{taskUuid}] → 200；
 * - 主权/接管/轮换/同步任务写端点挂权限码（反射断言）。
 */
class AdminIdentitySourceControllerTest {

    private val lifecycleService = mock(IBridgeSourceLifecycleService::class.java)
    private val identitySourceService = mock(IIdentitySourceService::class.java)
    private val identitySourceRepository = mock(IdentitySourceRepository::class.java)
    private val assembler = mock(IdentitySourceRespAssembler::class.java)
    private val syncTaskService = mock(IBridgeSyncTaskService::class.java)

    private val mapper = JsonMapper.builder().build()

    private val mockMvc = MockMvcBuilders.standaloneSetup(
        AdminIdentitySourceController(
            lifecycleService, identitySourceService, identitySourceRepository, assembler, syncTaskService,
        )
    ).setControllerAdvice(UniExceptionControllerAdvice()).build()

    init {
        // standalone MockMvc 无容器装配：ProblemRegistry 显式全量注册（幂等）
        UiamProblemCodes.registerAll()
    }

    private fun perform(block: () -> org.springframework.test.web.servlet.MvcResult): org.springframework.test.web.servlet.MvcResult {
        RequestContext.clear()
        try {
            RequestContext.setTenant(1L, "acme")
            return block()
        } finally {
            RequestContext.clear()
        }
    }

    private fun taskResp(uuid: String = "task-uuid-1") = BridgeSyncTaskResp(
        uuid = uuid,
        triggerType = BridgeSyncTriggerType.MANUAL,
        status = BridgeSyncTaskStatus.PENDING,
        createdAt = OffsetDateTime.now(),
        updatedAt = OffsetDateTime.now(),
    )

    @Test
    fun `create returns 201 with snake_case body and one-time sidecar credentials`() {
        `when`(lifecycleService.createSidecarSource(org.mockito.kotlin.eq(1L), org.mockito.kotlin.any())).thenReturn(
            IdentitySourceResp(
                id = "01980000-0000-7000-8000-00000000aa01",
                internalId = 500L,
                name = "老 ERP",
                type = "erp_sidecar",
                code = "legacy-erp",
                sovereigntyMode = SovereigntyMode.ERP_MASTER,
                sidecarCredentials = IdentitySourceSidecarCredentialsResp(
                    clientId = "c-1",
                    clientSecret = "cs-plain",
                    secretExposedAt = OffsetDateTime.now(),
                ),
                internalSidecarApplicationId = 77L,
            )
        )

        val body = """{"name":"老 ERP","type":"erp_sidecar","code":"legacy-erp","space_uuid":"sp-1"}"""
        val response = perform {
            mockMvc.perform(
                post("/admv1/identity-sources").contentType(MediaType.APPLICATION_JSON).content(body)
            ).andReturn()
        }.response

        assertEquals(201, response.status)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        // snake_case wire + 一次性凭据
        assertEquals("erp_master", json["sovereignty_mode"])
        @Suppress("UNCHECKED_CAST")
        val credentials = json["sidecar_credentials"] as Map<String, Any?>
        assertEquals("cs-plain", credentials["client_secret"])
        assertEquals("c-1", credentials["client_id"])
        // 内部雪花 id（双轨字段）不出网
        assertFalse(json.containsKey("sidecar_application_id"), json.keys.toString())
        assertFalse(json.containsKey("internal_id"), json.keys.toString())
    }

    @Test
    fun `get of an unknown source returns 404 problem json identity_source_not_found`() {
        `when`(identitySourceRepository.findByUuid("nope")).thenReturn(null)

        val response = perform {
            mockMvc.perform(get("/admv1/identity-sources/nope")).andReturn()
        }.response

        assertEquals(404, response.status)
        assertEquals("application/problem+json", response.contentType)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("identity_source_not_found", json["code"])
    }

    @Test
    fun `manual sync-task create returns 201 and delegates to the sync task service`() {
        `when`(syncTaskService.createManual("src-uuid-1")).thenReturn(taskResp())

        val response = perform {
            mockMvc.perform(post("/admv1/identity-sources/src-uuid-1/sync-tasks")).andReturn()
        }.response

        assertEquals(201, response.status)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("task-uuid-1", json["uuid"])
        assertEquals("manual", json["trigger_type"])
        assertEquals("pending", json["status"])
    }

    @Test
    fun `sync-task list and get return the page envelope and the task resp`() {
        `when`(
            syncTaskService.pageBySource("src-uuid-1", null, 1L, 20L)
        ).thenReturn(
            PageResult.of(listOf(taskResp()), 1L, 1L, 20L),
        )
        `when`(syncTaskService.get("src-uuid-1", "task-uuid-1")).thenReturn(taskResp())

        val list = perform {
            mockMvc.perform(get("/admv1/identity-sources/src-uuid-1/sync-tasks")).andReturn()
        }.response
        assertEquals(200, list.status)
        val listJson = mapper.readValue(list.contentAsString, Map::class.java)
        @Suppress("UNCHECKED_CAST")
        val data = listJson["data"] as List<Map<String, Any?>>
        assertEquals("task-uuid-1", data.single()["uuid"])
        @Suppress("UNCHECKED_CAST")
        val pagination = listJson["pagination"] as Map<String, Any?>
        assertEquals(1L, (pagination["total"] as Number).toLong())

        val detail = perform {
            mockMvc.perform(get("/admv1/identity-sources/src-uuid-1/sync-tasks/task-uuid-1")).andReturn()
        }.response
        assertEquals(200, detail.status)
        val detailJson = mapper.readValue(detail.contentAsString, Map::class.java)
        assertEquals("task-uuid-1", detailJson["uuid"])
    }

    @Test
    fun `transition and claim carry their permission codes`() {
        val controller = AdminIdentitySourceController(
            lifecycleService, identitySourceService, identitySourceRepository, assembler, syncTaskService,
        )

        fun codeOf(methodName: String): Array<String> {
            val method = controller.javaClass.methods.first { it.name == methodName }
            val annotation = method.getAnnotation(RequiresPermission::class.java)
            assertNotNull(annotation, "$methodName 应挂 @RequiresPermission")
            return annotation.value
        }

        assertEquals(listOf("tenant:identity_source:sovereignty"), codeOf("transitionSovereignty").toList())
        assertEquals(listOf("tenant:identity_source:sovereignty"), codeOf("claim").toList())
        assertEquals(listOf("tenant:identity_source:rotate_secret"), codeOf("rotateSecret").toList())
        assertEquals(listOf("tenant:identity_source:manage"), codeOf("create").toList())
        assertEquals(listOf("tenant:identity_source:manage"), codeOf("update").toList())
        assertEquals(listOf("tenant:identity_source:manage"), codeOf("delete").toList())
        assertEquals(listOf("tenant:identity_source:list"), codeOf("list").toList())
        assertEquals(listOf("tenant:identity_source:list"), codeOf("get").toList())
        assertEquals(listOf("tenant:identity_source:sync"), codeOf("createSyncTask").toList())
        assertEquals(listOf("tenant:identity_source:list"), codeOf("listSyncTasks").toList())
        assertEquals(listOf("tenant:identity_source:list"), codeOf("getSyncTask").toList())
    }

    @Test
    fun `sovereignty-transition without target_mode returns 400 problem json bad_request`() {
        val response = perform {
            mockMvc.perform(
                post("/admv1/identity-sources/src-uuid-1/sovereignty-transition")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("""{"force":false}"""),
            ).andReturn()
        }.response

        assertEquals(400, response.status)
        assertEquals("application/problem+json", response.contentType)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("bad_request", json["code"])
        // elvis 占位规避 Java any() 对 Kotlin 非空参数的 null 空检查（同模块裁定）
        verify(lifecycleService, never()).transitionSovereignty(
            any() ?: "",
            any() ?: SovereigntyTransitionReq(targetMode = SovereigntyMode.ERP_MASTER),
        )
    }
}
