package net.uiam.bridge.proxy

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.whenever
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.decision.ProgrammaticDecisionReq
import net.uiam.agent.decision.ProgrammaticDecisionResp
import net.uiam.agent.decision.ProgrammaticDecisionService
import net.uiam.agent.decision.ProgrammaticRemediation
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.service.IAuditLogService
import net.uiam.bridge.domain.req.BridgeProxyHttpReq
import net.uiam.bridge.domain.req.BridgeProxyInvokeReq
import net.uiam.bridge.domain.req.BridgeSubjectResolveReq
import net.uiam.bridge.domain.resp.BridgeSubjectResolveResp
import net.uiam.bridge.repository.BridgeSidecarApplicationRepository
import net.uiam.bridge.service.BridgeSubjectResolveService
import net.uiam.bridge.tunnel.BridgeTunnelMethods
import net.uiam.bridge.tunnel.BridgeTunnelRpc
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.businessProblem
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Duration
import java.util.concurrent.CompletableFuture
import kotlin.test.AfterTest

/**
 * BridgeProxyInvokeService 单测（Task 11 云端 proxy-invoke）：
 *
 * - 全链路顺序：源存在 → JWT 租户相等 → sidecar 凭证拒收 → PDP → 主体状态/映射 →
 *   隧道 → 审计；PDP 非 ALLOW 在隧道之前返回 200 denied 信封；
 * - ALLOW 后把 caller 上下文（membership_uuid/username/external_user_id/org_external_ids/
 *   agent_uuid/autonomy_level）与 obligations 塞进 erp.proxy_invoke 载荷；
 * - 保留头过滤：authorization/proxy-authorization/host/cookie/x-uiam-* 大小写不敏感剔除；
 * - 隧道离线 → identity_source_unreachable 上抛；adapter 业务错 → 200 erp_error 信封；
 * - 审计一条 SECURITY 记录（操作名/主体/outcome/时长），requestBody 恒空、args 不落任何字段。
 *
 * @author UIAM Team
 */
class BridgeProxyInvokeServiceTest {

    private val identitySourceRepository = mock(IdentitySourceRepository::class.java)
    private val sidecarApplicationRepository = mock(BridgeSidecarApplicationRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val decisionService = mock(ProgrammaticDecisionService::class.java)
    private val subjectResolveService = mock(BridgeSubjectResolveService::class.java)
    private val tunnelRpc = mock(BridgeTunnelRpc::class.java)
    private val auditLogService = mock(IAuditLogService::class.java)
    private val auditLogServiceProvider: ObjectProvider<IAuditLogService> = mock()

    private val service = BridgeProxyInvokeService(
        identitySourceRepository = identitySourceRepository,
        sidecarApplicationRepository = sidecarApplicationRepository,
        membershipRepository = membershipRepository,
        decisionService = decisionService,
        subjectResolveService = subjectResolveService,
        tunnelRpc = tunnelRpc,
        auditLogServiceProvider = auditLogServiceProvider,
    )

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

    companion object {
        private const val SRC_UUID = "src-uuid-1"
        private const val CALLER_MEMBERSHIP = "01980000-0000-7000-8000-00000000m001"
        private const val ARGS_MARKER = "TOP-SECRET-ARGS-VALUE"
    }

    @AfterTest
    fun cleanup() {
        SecurityContextHolder.clearContext()
        RequestContext.clear()
    }

    /** 租户主体 token（人类/数字员工，非 sidecar M2M）挂到 SecurityContext。 */
    private fun givenTenantToken(vararg claims: Pair<String, Any?>) {
        val builder = Jwt.withTokenValue("t").header("alg", "RS256").claim("sub", "human-sub")
        claims.forEach { (k, v) -> v?.let { builder.claim(k, it) } }
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(builder.build(), emptyList())
    }

    private fun allowDecision(
        obligations: Map<String, Any?>? = mapOf("spend_cap" to 500),
        autonomy: String? = "L2_AUTO",
    ) = ProgrammaticDecisionResp(
        decisionId = "01980000-0000-7000-8000-00000000dec1",
        allowed = true,
        decision = "ALLOW",
        effectiveAutonomyLevel = autonomy,
        obligations = obligations,
        evaluatedLayers = listOf("RBAC", "ABAC"),
    )

    private fun stubGates() {
        whenever(identitySourceRepository.findByUuid(SRC_UUID)).thenReturn(source)
        whenever(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-sidecar")
    }

    private fun stubPdp(decision: ProgrammaticDecisionResp) {
        whenever(decisionService.decide(any())).thenReturn(decision)
    }

    private fun stubResolve(
        memberStatus: String = "active",
        accountType: String = "human",
        externalUserId: String? = "EMP_009",
    ) {
        whenever(subjectResolveService.resolve(eq(source), any<BridgeSubjectResolveReq>())).thenReturn(
            BridgeSubjectResolveResp(
                membershipUuid = CALLER_MEMBERSHIP,
                username = "alice",
                externalUserId = externalUserId,
                accountType = accountType,
                orgExternalIds = listOf("ORG_100"),
                memberStatus = memberStatus,
            ),
        )
    }

    private fun stubTunnel(answer: Map<String, Any?>) {
        whenever(tunnelRpc.request(any(), any(), any(), any()))
            .thenReturn(CompletableFuture.completedFuture(answer))
    }

    /** 全链路就绪（PDP ALLOW + 活跃主体 + 隧道应答），token 由各用例自设。 */
    private fun stubHappyPath(decision: ProgrammaticDecisionResp = allowDecision()) {
        stubGates()
        stubPdp(decision)
        stubResolve()
        stubTunnel(
            mapOf(
                "status_code" to 200,
                "headers" to mapOf("content-type" to "application/json"),
                "data" to mapOf("order_id" to "A-1"),
            ),
        )
    }

    private fun invokeReq(
        operation: String = "erp.order.query",
        riskLevel: String = "read",
        agentUuid: String? = null,
        subjectMembershipUuid: String? = null,
        args: Map<String, Any?>? = mapOf("order_id" to ARGS_MARKER),
        mandateToken: String? = null,
        http: BridgeProxyHttpReq? = BridgeProxyHttpReq(
            method = "GET",
            path = "/api/orders",
            query = "page=1",
            headers = linkedMapOf(
                "X-Custom" to "ok",
                "Authorization" to "Bearer leaked",
                "cookie" to "a=b",
                "X-UIAM-Mandate-Token" to "hdr-token",
                "Host" to "erp.local",
                "Proxy-Authorization" to "Basic leaked",
            ),
            bodyBase64 = "YWJj",
        ),
    ) = BridgeProxyInvokeReq(
        operation = operation,
        riskLevel = riskLevel,
        agentUuid = agentUuid,
        subjectMembershipUuid = subjectMembershipUuid,
        args = args,
        mandateToken = mandateToken,
        http = http,
    )

    // ================================ 1. allowed 全链路 ================================

    @Test
    fun `allowed decision relays through the tunnel with caller context and obligations`() {
        givenTenantToken(
            "tenant_id" to 1L,
            "membership_uuid" to CALLER_MEMBERSHIP,
            "caller_client_id" to "codex-cli",
            "delegation_mode" to "delegated",
        )
        stubHappyPath()

        val resp = service.invoke(SRC_UUID, invokeReq(), mandateTokenHeader = null)

        // PDP 收到的请求形状
        val pdpCaptor = argumentCaptor<ProgrammaticDecisionReq>()
        verify(decisionService).decide(pdpCaptor.capture())
        val pdpReq = pdpCaptor.firstValue
        assertEquals("erp.order.query", pdpReq.tool.name)
        assertEquals("erp_sidecar", pdpReq.tool.category)
        assertEquals("read", pdpReq.tool.riskLevel)
        assertEquals("execute", pdpReq.action)
        assertEquals("codex-cli", pdpReq.context?.callerClientId)
        assertEquals("delegated", pdpReq.context?.delegationMode)

        // 隧道载荷形状（caller 上下文 + obligations）
        val rpcCaptor = argumentCaptor<String, String, Map<String, Any?>, Duration>()
        verify(tunnelRpc).request(
            rpcCaptor.first.capture(),
            rpcCaptor.second.capture(),
            rpcCaptor.third.capture(),
            rpcCaptor.fourth.capture(),
        )
        assertEquals(BridgeTunnelMethods.ERP_PROXY_INVOKE, rpcCaptor.second.firstValue)
        assertEquals(Duration.ofSeconds(30), rpcCaptor.fourth.firstValue)
        val payload = rpcCaptor.third.firstValue
        assertNotNull(payload["request_id"])
        val caller = payload["caller"] as Map<*, *>
        assertEquals(CALLER_MEMBERSHIP, caller["membership_uuid"])
        assertEquals("alice", caller["username"])
        assertEquals("EMP_009", caller["external_user_id"])
        assertEquals(listOf("ORG_100"), caller["org_external_ids"])
        assertEquals("L2_AUTO", caller["autonomy_level"])
        assertEquals("erp.order.query", payload["operation"])
        assertEquals(mapOf("spend_cap" to 500), payload["obligations"])
        // http 块整体钉形（method 为修复轮新增：adapter 需要知道调用方式）
        val http = payload["http"] as Map<*, *>
        assertEquals("GET", http["method"])
        assertEquals("/api/orders", http["path"])
        assertEquals("page=1", http["query"])
        assertEquals("YWJj", http["body_base64"])

        // 应答信封
        assertTrue(resp.allowed)
        assertEquals(200, resp.statusCode)
        assertEquals(mapOf("content-type" to "application/json"), resp.headers)
        assertEquals(mapOf("order_id" to "A-1"), resp.data)
        assertEquals("01980000-0000-7000-8000-00000000dec1", resp.decisionId)
    }

    // ================================ 2. PDP 非 ALLOW ================================

    @Test
    fun `approval required returns allowed false with remediation and never touches the tunnel`() {
        givenTenantToken("tenant_id" to 1L, "membership_uuid" to CALLER_MEMBERSHIP)
        stubGates()
        stubPdp(
            ProgrammaticDecisionResp(
                decisionId = "01980000-0000-7000-8000-00000000dec2",
                allowed = false,
                decision = "APPROVAL_REQUIRED",
                reasonCode = "L1_SUPERVISED_WRITE_APPROVAL_REQUIRED",
                remediation = ProgrammaticRemediation(type = "APPROVAL_REQUIRED", approvalId = "ap-uuid-1"),
            ),
        )

        val resp = service.invoke(SRC_UUID, invokeReq(riskLevel = "write"), mandateTokenHeader = null)

        assertFalse(resp.allowed)
        assertEquals("L1_SUPERVISED_WRITE_APPROVAL_REQUIRED", resp.reasonCode)
        assertEquals("APPROVAL_REQUIRED", resp.remediation?.get("type"))
        assertEquals("ap-uuid-1", resp.remediation?.get("approval_id"))
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
        verify(subjectResolveService, never()).resolve(any(), any())
    }

    // ================================ 3. 租户不匹配 ================================

    @Test
    fun `tenant mismatch is rejected`() {
        givenTenantToken("tenant_id" to 2L, "membership_uuid" to CALLER_MEMBERSHIP)
        stubGates()

        val ex = assertThrows<ProblemException> { service.invoke(SRC_UUID, invokeReq(), mandateTokenHeader = null) }

        assertEquals("tenant_mismatch", ex.code)
        verify(decisionService, never()).decide(any())
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
    }

    // ================================ 4/5. 主体检查 ================================

    @Test
    fun `disabled member is rejected`() {
        // 主体自认（显式 subject 与 JWT 派生主体一致——actor binding 修复后的合法形态）
        givenTenantToken("tenant_id" to 1L, "membership_uuid" to "m-explicit")
        stubGates()
        stubPdp(allowDecision())
        stubResolve(memberStatus = "disabled")

        val ex = assertThrows<ProblemException> {
            service.invoke(SRC_UUID, invokeReq(subjectMembershipUuid = "m-explicit"), mandateTokenHeader = null)
        }

        assertEquals("access_denied", ex.code)
        // 显式主体原样进入 resolve-subject
        val resolveCaptor = argumentCaptor<BridgeSubjectResolveReq>()
        verify(subjectResolveService).resolve(eq(source), resolveCaptor.capture())
        assertEquals("m-explicit", resolveCaptor.firstValue.membershipUuid)
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
    }

    @Test
    fun `member without external mapping returns 404 external_mapping_not_found`() {
        givenTenantToken("tenant_id" to 1L, "membership_uuid" to CALLER_MEMBERSHIP)
        stubGates()
        stubPdp(allowDecision())
        stubResolve(externalUserId = null)

        val ex = assertThrows<ProblemException> { service.invoke(SRC_UUID, invokeReq(), mandateTokenHeader = null) }

        assertEquals("external_mapping_not_found", ex.code)
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
    }

    // ================================ 6. 隧道离线 ================================

    @Test
    fun `tunnel offline surfaces identity_source_unreachable`() {
        givenTenantToken("tenant_id" to 1L, "membership_uuid" to CALLER_MEMBERSHIP)
        stubGates()
        stubPdp(allowDecision())
        stubResolve()
        whenever(tunnelRpc.request(any(), any(), any(), any())).thenReturn(
            CompletableFuture.failedFuture(businessProblem(ErrorCodeEnum.IDENTITY_SOURCE_UNREACHABLE, "源不在线")),
        )

        val ex = assertThrows<ProblemException> { service.invoke(SRC_UUID, invokeReq(), mandateTokenHeader = null) }

        assertEquals("identity_source_unreachable", ex.code)
    }

    // ================================ 7. mandate 双通道 ================================

    @Test
    fun `mandate token from the header reaches the pdp`() {
        givenTenantToken("tenant_id" to 1L, "membership_uuid" to CALLER_MEMBERSHIP)
        stubHappyPath()

        service.invoke(SRC_UUID, invokeReq(), mandateTokenHeader = "hdr-mnd")
        service.invoke(SRC_UUID, invokeReq(mandateToken = "body-mnd"), mandateTokenHeader = "hdr-mnd")

        val pdpCaptor = argumentCaptor<ProgrammaticDecisionReq>()
        verify(decisionService, times(2)).decide(pdpCaptor.capture())
        assertEquals("hdr-mnd", pdpCaptor.firstValue.mandateToken)
        assertEquals("body-mnd", pdpCaptor.secondValue.mandateToken)
    }

    // ================================ 8. 审计 ================================

    @Test
    fun `audit entry records operation and outcome without args`() {
        givenTenantToken("tenant_id" to 1L, "membership_uuid" to CALLER_MEMBERSHIP)
        stubHappyPath()
        whenever(auditLogServiceProvider.ifAvailable).thenReturn(auditLogService)

        service.invoke(SRC_UUID, invokeReq(), mandateTokenHeader = null)

        val captor = argumentCaptor<AuditLogEntity>()
        verify(auditLogService).saveAsync(captor.capture())
        val entity = captor.firstValue
        assertEquals("SECURITY", entity.auditType)
        // 写侧动作必须是 AuditActionEnum 成员的 code（非自由串、非 wire 小写形式）：
        // AuditLogRsqlFilterAdapter 把 RSQL action raw 解析为枚举 code 后与列值等值比较，
        // 自由串入库即不可查（Task 12 run 4 实证 → 复审修正收编枚举）
        assertEquals(AuditActionEnum.ERP_PROXY_INVOKE, entity.action?.let(AuditActionEnum::fromCode))
        assertEquals(AuditActionEnum.ERP_PROXY_INVOKE.code, entity.action)
        assertEquals("erp.order.query", entity.targetName)
        assertEquals(CALLER_MEMBERSHIP, entity.username)
        assertNull(entity.requestBody)
        assertNotNull(entity.duration)
        assertEquals("SUCCESS", entity.result)
        // args / http / 应答数据永不入任何审计字段
        assertFalse(entity.toString().contains(ARGS_MARKER))
        assertFalse(entity.toString().contains("Bearer leaked"))
        assertFalse(entity.toString().contains("A-1"))
    }

    // ================================ 9. 保留头过滤 ================================

    @Test
    fun `reserved caller headers are dropped before the frame is built`() {
        givenTenantToken("tenant_id" to 1L, "membership_uuid" to CALLER_MEMBERSHIP)
        stubHappyPath()

        service.invoke(SRC_UUID, invokeReq(), mandateTokenHeader = null)

        val rpcCaptor = argumentCaptor<String, String, Map<String, Any?>, Duration>()
        verify(tunnelRpc).request(
            rpcCaptor.first.capture(),
            rpcCaptor.second.capture(),
            rpcCaptor.third.capture(),
            rpcCaptor.fourth.capture(),
        )
        val http = rpcCaptor.third.firstValue["http"] as Map<*, *>
        val headers = http["headers"] as Map<*, *>
        assertEquals(setOf("X-Custom"), headers.keys)
        assertFalse(headers.toString().contains("leaked"))
    }

    // ================================ 10. actor binding（修复轮：JWT 即执行者） ================================

    @Test
    fun `agent token naming another agent is refused before the pdp`() {
        givenTenantToken("tenant_id" to 1L, "agent_id" to "agent-self")
        stubGates()

        val resp = service.invoke(SRC_UUID, invokeReq(agentUuid = "agent-other"), mandateTokenHeader = null)

        assertFalse(resp.allowed)
        assertEquals("agent_not_allowed", resp.reasonCode)
        assertNull(resp.decisionId)
        verify(decisionService, never()).decide(any())
        verify(subjectResolveService, never()).resolve(any(), any())
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
    }

    @Test
    fun `agent token naming another subject is refused before the pdp`() {
        givenTenantToken("tenant_id" to 1L, "agent_id" to "agent-self", "membership_uuid" to CALLER_MEMBERSHIP)
        stubGates()

        val resp = service.invoke(SRC_UUID, invokeReq(subjectMembershipUuid = "m-other"), mandateTokenHeader = null)

        assertFalse(resp.allowed)
        assertEquals("subject_not_allowed", resp.reasonCode)
        verify(decisionService, never()).decide(any())
        verify(subjectResolveService, never()).resolve(any(), any())
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
    }

    @Test
    fun `human caller naming another member is refused before the pdp`() {
        givenTenantToken("tenant_id" to 1L, "membership_uuid" to CALLER_MEMBERSHIP)
        stubGates()

        val resp = service.invoke(SRC_UUID, invokeReq(subjectMembershipUuid = "m-other"), mandateTokenHeader = null)

        assertFalse(resp.allowed)
        assertEquals("subject_not_allowed", resp.reasonCode)
        verify(decisionService, never()).decide(any())
        verify(tunnelRpc, never()).request(any(), any(), any(), any())
    }

    @Test
    fun `agent token naming its own agent and subject passes`() {
        givenTenantToken("tenant_id" to 1L, "agent_id" to "agent-self", "membership_uuid" to CALLER_MEMBERSHIP)
        stubHappyPath()

        val resp = service.invoke(
            SRC_UUID,
            invokeReq(agentUuid = "agent-self", subjectMembershipUuid = CALLER_MEMBERSHIP),
            mandateTokenHeader = null,
        )

        assertTrue(resp.allowed)
        val pdpCaptor = argumentCaptor<ProgrammaticDecisionReq>()
        verify(decisionService).decide(pdpCaptor.capture())
        assertEquals("agent-self", pdpCaptor.firstValue.agentUuid)
        assertEquals(CALLER_MEMBERSHIP, pdpCaptor.firstValue.subjectMembershipUuid)
    }

    @Test
    fun `broker application may name another agent and subject`() {
        givenTenantToken("tenant_id" to 1L, "client_id" to "broker-app")
        stubHappyPath()
        whenever(decisionService.isBrokerCaller(any())).thenReturn(true)

        val resp = service.invoke(
            SRC_UUID,
            invokeReq(agentUuid = "agent-other", subjectMembershipUuid = "m-other"),
            mandateTokenHeader = null,
        )

        assertTrue(resp.allowed)
        val pdpCaptor = argumentCaptor<ProgrammaticDecisionReq>()
        verify(decisionService).decide(pdpCaptor.capture())
        assertEquals("agent-other", pdpCaptor.firstValue.agentUuid)
        assertEquals("m-other", pdpCaptor.firstValue.subjectMembershipUuid)
    }
}
