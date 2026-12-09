package net.uiam.bridge.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.eq
import org.mockito.kotlin.whenever
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.MediaType
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.agent.decision.ProgrammaticDecisionResp
import net.uiam.agent.decision.ProgrammaticDecisionService
import net.uiam.audit.service.IAuditLogService
import net.uiam.bridge.domain.req.BridgeSubjectResolveReq
import net.uiam.bridge.domain.resp.BridgeSubjectResolveResp
import net.uiam.bridge.proxy.BridgeProxyInvokeService
import net.uiam.bridge.repository.BridgeSidecarApplicationRepository
import net.uiam.bridge.security.BridgeSourceGuard
import net.uiam.bridge.service.BridgeSubjectResolveService
import net.uiam.bridge.service.IBridgeSyncTaskService
import net.uiam.bridge.sync.BridgeSyncService
import net.uiam.bridge.tunnel.BridgeTunnelRpc
import net.uiam.bridge.writeback.BridgeWritebackAckService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice
import java.util.concurrent.CompletableFuture
import kotlin.test.AfterTest

/**
 * BridgeRuntimeController `/proxy-invoke` 契约测试（standalone MockMvc + 统一错误出口）。
 *
 * 用真实 [BridgeProxyInvokeService]（collaborator 全 mock）打 HTTP 边界：
 * - `POST /v1/bridge/sources/{uuid}/proxy-invoke` → 200 allowed 信封（snake_case wire）；
 * - sidecar 凭证（client_id 与源绑定应用相等）不可作为调用方 → 403
 *   problem+json `bridge_source_forbidden`，隧道不被触达；
 * - bean validation 越界（operation > 100 字符）→ 400 problem+json `bad_request`。
 *
 * @author UIAM Team
 */
class BridgeProxyInvokeControllerTest {

    // controller 既有 collaborator
    private val guard = mock(BridgeSourceGuard::class.java)
    private val syncTaskService = mock(IBridgeSyncTaskService::class.java)
    private val subjectResolveService = mock(BridgeSubjectResolveService::class.java)
    private val syncService = mock(BridgeSyncService::class.java)
    private val writebackAckService = mock(BridgeWritebackAckService::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val spaceRepository = mock(SpaceRepository::class.java)

    // proxy-invoke 真实服务的 collaborator
    private val identitySourceRepository = mock(IdentitySourceRepository::class.java)
    private val sidecarApplicationRepository = mock(BridgeSidecarApplicationRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val decisionService = mock(ProgrammaticDecisionService::class.java)
    private val tunnelRpc = mock(BridgeTunnelRpc::class.java)
    private val auditLogServiceProvider: ObjectProvider<IAuditLogService> = mock()

    private val proxyInvokeService = BridgeProxyInvokeService(
        identitySourceRepository = identitySourceRepository,
        sidecarApplicationRepository = sidecarApplicationRepository,
        membershipRepository = membershipRepository,
        decisionService = decisionService,
        subjectResolveService = subjectResolveService,
        tunnelRpc = tunnelRpc,
        auditLogServiceProvider = auditLogServiceProvider,
    )

    private val mapper = tools.jackson.databind.json.JsonMapper.builder().findAndAddModules().build()

    private val mockMvc = MockMvcBuilders.standaloneSetup(
        BridgeRuntimeController(
            guard, syncTaskService, subjectResolveService, syncService, writebackAckService,
            proxyInvokeService, tenantRepository, spaceRepository,
        )
    ).setControllerAdvice(UniExceptionControllerAdvice()).build()

    init {
        // standalone MockMvc 无容器装配：ProblemRegistry 显式全量注册（幂等）
        net.uiam.core.exception.UiamProblemCodes.registerAll()
    }

    private val source = IdentitySourceEntity(
        id = 1L,
        uuid = "01980000-0000-7000-8000-00000000aa01",
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        sidecarApplicationId = 77L,
    )

    @AfterTest
    fun cleanup() {
        SecurityContextHolder.clearContext()
        RequestContext.clear()
    }

    private fun givenToken(vararg claims: Pair<String, Any?>) {
        val builder = Jwt.withTokenValue("t").header("alg", "RS256").claim("sub", "human-sub")
        claims.forEach { (k, v) -> v?.let { builder.claim(k, it) } }
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(builder.build(), emptyList())
    }

    private fun stubAllowedFlow() {
        whenever(identitySourceRepository.findByUuid("src-uuid-1")).thenReturn(source)
        whenever(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-sidecar-app")
        whenever(decisionService.decide(any())).thenReturn(
            ProgrammaticDecisionResp(
                decisionId = "01980000-0000-7000-8000-00000000dec1",
                allowed = true,
                decision = "ALLOW",
                effectiveAutonomyLevel = "L2_AUTO",
                obligations = mapOf("spend_cap" to 500),
            ),
        )
        whenever(subjectResolveService.resolve(eq(source), any<BridgeSubjectResolveReq>())).thenReturn(
            BridgeSubjectResolveResp(
                membershipUuid = "01980000-0000-7000-8000-00000000m001",
                username = "alice",
                externalUserId = "EMP_009",
                accountType = "human",
                memberStatus = "active",
            ),
        )
        whenever(tunnelRpc.request(any(), any(), any(), any())).thenReturn(
            CompletableFuture.completedFuture(
                mapOf(
                    "status_code" to 200,
                    "headers" to mapOf("content-type" to "application/json"),
                    "data" to mapOf("order_id" to "A-1"),
                ),
            ),
        )
    }

    private fun performProxyInvoke(body: String) = mockMvc.perform(
        post("/v1/bridge/sources/src-uuid-1/proxy-invoke")
            .contentType(MediaType.APPLICATION_JSON)
            .content(body),
    ).andReturn().response

    @Test
    fun `proxy-invoke returns 200 with the envelope`() {
        givenToken("tenant_id" to 1L, "membership_uuid" to "01980000-0000-7000-8000-00000000m001")
        stubAllowedFlow()

        val response = performProxyInvoke(
            """{"operation":"erp.order.query","risk_level":"read",
               "args":{"order_id":"A-1"},
               "http":{"path":"/api/orders","query":"page=1","headers":{"X-Custom":"ok"}}}""",
        )

        assertEquals(200, response.status)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals(true, json["allowed"])
        assertEquals(200, (json["status_code"] as Number).toInt())
        @Suppress("UNCHECKED_CAST")
        val data = json["data"] as Map<String, Any?>
        assertEquals("A-1", data["order_id"])
    }

    @Test
    fun `sidecar credential is not accepted as the caller`() {
        givenToken(
            "tenant_id" to 1L,
            "membership_uuid" to "01980000-0000-7000-8000-00000000m001",
            "client_id" to "c-sidecar-app",
        )
        whenever(identitySourceRepository.findByUuid("src-uuid-1")).thenReturn(source)
        whenever(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-sidecar-app")

        val response = performProxyInvoke("""{"operation":"erp.order.query","risk_level":"read"}""")

        assertEquals(403, response.status)
        assertEquals("application/problem+json", response.contentType)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("bridge_source_forbidden", json["code"])
        assertFalse(response.contentAsString.contains("order"))
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
    }

    @Test
    fun `proxy-invoke with an oversized operation returns 400 problem json`() {
        givenToken("tenant_id" to 1L, "membership_uuid" to "01980000-0000-7000-8000-00000000m001")
        whenever(identitySourceRepository.findByUuid("src-uuid-1")).thenReturn(source)

        val response = performProxyInvoke(
            """{"operation":"${"o".repeat(101)}","risk_level":"read"}""",
        )

        assertEquals(400, response.status)
        assertEquals("application/problem+json", response.contentType)
        val json = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("bad_request", json["code"])
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
    }
}
