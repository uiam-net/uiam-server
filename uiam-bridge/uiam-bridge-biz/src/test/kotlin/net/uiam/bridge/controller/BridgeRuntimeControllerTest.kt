package net.uiam.bridge.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.http.MediaType
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.bridge.domain.enums.BridgeSyncTaskStatus
import net.uiam.bridge.domain.enums.BridgeSyncTriggerType
import net.uiam.bridge.domain.enums.BridgeWritebackStatus
import net.uiam.bridge.domain.req.BridgeSubjectResolveReq
import net.uiam.bridge.domain.req.BridgeSyncBatchReq
import net.uiam.bridge.domain.resp.BridgeSyncBatchResp
import net.uiam.bridge.domain.resp.BridgeSyncTaskResp
import net.uiam.bridge.domain.resp.BridgeWritebackAckResp
import net.uiam.bridge.security.BridgeSourceGuard
import net.uiam.bridge.service.BridgeSubjectResolveService
import net.uiam.bridge.service.IBridgeSyncTaskService
import net.uiam.bridge.sync.BridgeSyncService
import net.uiam.bridge.writeback.BridgeWritebackAckService
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.exception.UiamProblemCodes
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice
import org.mockito.kotlin.any
import org.mockito.kotlin.eq
import tools.jackson.databind.json.JsonMapper

/**
 * BridgeRuntimeController 契约测试（standalone MockMvc + 统一错误出口）：
 *
 * - `GET /v1/bridge/sources/{uuid}/manifest` → 200 snake_case wire（含 server_time 与游标基线）；
 * - `POST /v1/bridge/sources/{uuid}/sync-tasks` → 201（sidecar 只能 scheduled/startup）；
 * - `POST .../sync-tasks/{taskUuid}/complete` → 200；
 * - `POST .../resolve-subject` 未绑定成员 → 404 problem+json `external_mapping_not_found`；
 * - 守卫拒绝 → 403 problem+json `bridge_source_forbidden`（fail-closed 出网一致）。
 *
 * @author UIAM Team
 */
class BridgeRuntimeControllerTest {

    private val guard = mock(BridgeSourceGuard::class.java)
    private val syncTaskService = mock(IBridgeSyncTaskService::class.java)
    private val subjectResolveService = mock(BridgeSubjectResolveService::class.java)
    private val syncService = mock(BridgeSyncService::class.java)
    private val writebackAckService = mock(BridgeWritebackAckService::class.java)
    private val proxyInvokeService = mock(net.uiam.bridge.proxy.BridgeProxyInvokeService::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val spaceRepository = mock(SpaceRepository::class.java)

    private val mapper = JsonMapper.builder().findAndAddModules().build()

    private val mockMvc = MockMvcBuilders.standaloneSetup(
        BridgeRuntimeController(
            guard, syncTaskService, subjectResolveService, syncService, writebackAckService,
            proxyInvokeService, tenantRepository, spaceRepository,
        )
    ).setControllerAdvice(UniExceptionControllerAdvice()).build()

    init {
        // standalone MockMvc 无容器装配：ProblemRegistry 显式全量注册（幂等）
        UiamProblemCodes.registerAll()
    }

    private val source = IdentitySourceEntity(
        id = 1L,
        uuid = "01980000-0000-7000-8000-00000000aa01",
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        spaceId = 9L,
        sovereigntyMode = SovereigntyMode.ERP_MASTER,
        passThroughAuthEnabled = true,
        writebackEnabled = false,
        sidecarApplicationId = 77L,
        syncCursors = """{"user":"cursor-42"}""",
    )

    @Test
    fun `manifest returns snake_case keys and server_time`() {
        `when`(guard.requireBound("src-uuid-1")).thenReturn(source)
        `when`(tenantRepository.findTenantById(1L)).thenReturn(TenantEntity(id = 1L, code = "acme", name = "Acme"))
        `when`(spaceRepository.findSpaceById(9L)).thenReturn(SpaceEntity(id = 9L, uuid = "sp-uuid-9", code = "erp"))

        val response = mockMvc.perform(get("/v1/bridge/sources/src-uuid-1/manifest")).andReturn().response

        assertEquals(200, response.status)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("01980000-0000-7000-8000-00000000aa01", json["source_uuid"])
        assertEquals("acme", json["tenant_code"])
        assertEquals("sp-uuid-9", json["space_uuid"])
        assertEquals("erp_master", json["sovereignty_mode"])
        assertEquals(true, json["pass_through_auth_enabled"])
        assertEquals(false, json["writeback_enabled"])
        @Suppress("UNCHECKED_CAST")
        val cursors = json["sync_cursors"] as Map<String, Any?>
        assertEquals("cursor-42", cursors["user"])
        assertNotNull(json["server_time"])
    }

    @Test
    fun `sync-task create returns 201 and complete returns 200`() {
        `when`(guard.requireBound("src-uuid-1")).thenReturn(source)
        `when`(syncTaskService.createFromSidecar(eq(source), eq(BridgeSyncTriggerType.SCHEDULED))).thenReturn(
            BridgeSyncTaskResp(uuid = "task-uuid-1", triggerType = BridgeSyncTriggerType.SCHEDULED, status = BridgeSyncTaskStatus.PENDING),
        )
        `when`(syncTaskService.complete(eq(source), eq("task-uuid-1"), any())).thenReturn(
            BridgeSyncTaskResp(
                uuid = "task-uuid-1",
                triggerType = BridgeSyncTriggerType.SCHEDULED,
                status = BridgeSyncTaskStatus.SUCCEEDED,
                finishedAt = java.time.OffsetDateTime.now(),
            ),
        )

        val created = mockMvc.perform(
            post("/v1/bridge/sources/src-uuid-1/sync-tasks")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"trigger_type":"scheduled"}"""),
        ).andReturn().response

        assertEquals(201, created.status)
        val createdJson = mapper.readValue(created.contentAsString, Map::class.java)
        assertEquals("task-uuid-1", createdJson["uuid"])
        assertEquals("scheduled", createdJson["trigger_type"])
        assertEquals("pending", createdJson["status"])

        val completed = mockMvc.perform(
            post("/v1/bridge/sources/src-uuid-1/sync-tasks/task-uuid-1/complete")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"status":"succeeded"}"""),
        ).andReturn().response

        assertEquals(200, completed.status)
        val completedJson = mapper.readValue(completed.contentAsString, Map::class.java)
        assertEquals("succeeded", completedJson["status"])
    }

    @Test
    fun `sync-batch applies a batch and returns 200 with counts`() {
        `when`(guard.requireBound("src-uuid-1")).thenReturn(source)
        `when`(syncService.applyBatch(eq(source), any<BridgeSyncBatchReq>())).thenReturn(
            BridgeSyncBatchResp(
                entityType = net.uiam.core.domain.enums.bridge.BridgeEntityType.ORG,
                acceptedCursor = "cursor-next",
                counts = net.uiam.bridge.domain.resp.BridgeSyncCounts(created = 2, updated = 1),
                failed = emptyList(),
            ),
        )

        val response = mockMvc.perform(
            post("/v1/bridge/sources/src-uuid-1/sync-batches")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"entity_type":"org","next_cursor":"cursor-next","items":[{"external_id":"d1","code":"D1","name":"研发部"}]}"""),
        ).andReturn().response

        assertEquals(200, response.status)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("org", json["entity_type"])
        assertEquals("cursor-next", json["accepted_cursor"])
        @Suppress("UNCHECKED_CAST")
        val counts = json["counts"] as Map<String, Any?>
        assertEquals(2, (counts["created"] as Number).toInt())
        assertEquals(1, (counts["updated"] as Number).toInt())
    }

    @Test
    fun `sync-batch with empty items returns 400 problem json bad_request`() {
        `when`(guard.requireBound("src-uuid-1")).thenReturn(source)

        val response = mockMvc.perform(
            post("/v1/bridge/sources/src-uuid-1/sync-batches")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"entity_type":"org","items":[]}"""),
        ).andReturn().response

        assertEquals(400, response.status)
        assertEquals("application/problem+json", response.contentType)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("bad_request", json["code"])
        verify(syncService, never()).applyBatch(any(), any<BridgeSyncBatchReq>())
    }

    @Test
    fun `resolve-subject with a blank membership uuid returns 400 problem json bad_request`() {
        `when`(guard.requireBound("src-uuid-1")).thenReturn(source)

        val response = mockMvc.perform(
            post("/v1/bridge/sources/src-uuid-1/resolve-subject")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"membership_uuid":"   "}"""),
        ).andReturn().response

        assertEquals(400, response.status)
        assertEquals("application/problem+json", response.contentType)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("bad_request", json["code"])
        verify(subjectResolveService, never()).resolve(any(), any<BridgeSubjectResolveReq>())
    }

    @Test
    fun `resolve-subject of an unbound member returns 404 problem json external_mapping_not_found`() {
        `when`(guard.requireBound("src-uuid-1")).thenReturn(source)
        `when`(subjectResolveService.resolve(eq(source), any<BridgeSubjectResolveReq>())).thenAnswer {
            throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "成员未绑定 ERP 外部标识")
        }

        val response = mockMvc.perform(
            post("/v1/bridge/sources/src-uuid-1/resolve-subject")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"membership_uuid":"m-uuid-1"}"""),
        ).andReturn().response

        assertEquals(404, response.status)
        assertEquals("application/problem+json", response.contentType)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("external_mapping_not_found", json["code"])
    }

    @Test
    fun `writeback ack returns 200 with the wire status`() {
        `when`(guard.requireBound("src-uuid-1")).thenReturn(source)
        `when`(
            writebackAckService.ack(eq(source), eq("evt-uuid-1"), any())
        ).thenReturn(BridgeWritebackAckResp(eventUuid = "evt-uuid-1", status = BridgeWritebackStatus.DELIVERED))

        val response = mockMvc.perform(
            post("/v1/bridge/sources/src-uuid-1/writeback-events/evt-uuid-1/ack")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"applied":true,"external_id":"EMP_009"}"""),
        ).andReturn().response

        assertEquals(200, response.status)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("evt-uuid-1", json["event_uuid"])
        assertEquals("delivered", json["status"])
    }

    @Test
    fun `writeback ack of another source's event returns 404 problem json`() {
        `when`(guard.requireBound("src-uuid-1")).thenReturn(source)
        `when`(
            writebackAckService.ack(eq(source), eq("evt-uuid-2"), any())
        ).thenAnswer {
            throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "回写事件不存在: evt-uuid-2")
        }

        val response = mockMvc.perform(
            post("/v1/bridge/sources/src-uuid-1/writeback-events/evt-uuid-2/ack")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"applied":false,"error_message":"ERP 部门不存在"}"""),
        ).andReturn().response

        assertEquals(404, response.status)
        assertEquals("application/problem+json", response.contentType)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("resource_not_found", json["code"])
    }

    @Test
    fun `guard rejection surfaces as 403 problem json bridge_source_forbidden`() {
        `when`(guard.requireBound("src-uuid-1")).thenAnswer {
            throwError(ErrorCodeEnum.BRIDGE_SOURCE_FORBIDDEN, "Sidecar 凭证与该身份源不匹配")
        }

        val response = mockMvc.perform(get("/v1/bridge/sources/src-uuid-1/manifest")).andReturn().response

        assertEquals(403, response.status)
        assertEquals("application/problem+json", response.contentType)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("bridge_source_forbidden", json["code"])
    }
}
