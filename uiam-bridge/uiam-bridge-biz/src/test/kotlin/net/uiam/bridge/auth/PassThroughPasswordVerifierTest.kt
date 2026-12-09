package net.uiam.bridge.auth

import java.time.Duration
import java.util.concurrent.CompletableFuture
import kotlin.test.AfterTest
import kotlin.test.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argThat
import org.mockito.kotlin.eq
import net.uiam.bridge.tunnel.BridgeTunnelRemoteException
import net.uiam.bridge.tunnel.BridgeTunnelRpc
import net.uiam.core.bridge.IPassThroughPasswordVerifier
import net.uiam.core.bridge.PassThroughVerifyResult
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import org.mockito.Mockito.`when`

/**
 * [PassThroughPasswordVerifier] 单测：
 *
 * - payload 携带 external_user_id / username / password，5 秒超时；
 * - 无启用透传认证的源 → NOT_APPLICABLE（不发 RPC）；
 * - 隧道离线/超时 → ProblemException(identity_source_unreachable) 原样上抛；
 * - adapter erp_unreachable → 同样折算 identity_source_unreachable（legacy ERP 挂了
 *   而隧道在，不是凭据失败）；adapter 其他业务错误 → REJECTED；
 * - verified 非 true 一律 REJECTED；候选租户与上下文租户不同仍按 membership 自身租户校验。
 *
 * @author UIAM Team
 */
class PassThroughPasswordVerifierTest {

    private val membershipRepository = mock(MembershipRepository::class.java)
    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val sourceRepository = mock(IdentitySourceRepository::class.java)
    private val tunnelRpc = mock(BridgeTunnelRpc::class.java)

    private val verifier = PassThroughPasswordVerifier(
        membershipRepository,
        bindingRepository,
        sourceRepository,
        tunnelRpc,
    )

    @AfterTest
    fun tearDown() {
        RequestContext.clear()
    }

    private fun member(id: Long = 11L, username: String = "zhangsan", tenantId: Long = 1L) = MembershipEntity(
        id = id,
        uuid = "member-uuid-$id",
        tenantId = tenantId,
        spaceId = 9L,
        username = username,
    )

    private fun binding(sourceId: Long, externalId: String = "EMP_1001") = IdentitySourceBindingEntity(
        id = sourceId * 10,
        uuid = "binding-$sourceId",
        tenantId = 1L,
        spaceId = 9L,
        sourceId = sourceId,
        entityType = BridgeEntityType.USER,
        externalId = externalId,
        internalId = 11L,
        managedBySource = true,
    )

    private fun source(
        id: Long,
        uuid: String = "source-uuid-$id",
        status: Int = 1,
        passThroughAuthEnabled: Boolean = true,
        sovereigntyMode: SovereigntyMode = SovereigntyMode.ERP_MASTER,
    ) = IdentitySourceEntity(
        id = id,
        uuid = uuid,
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp-$id",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = status,
        passThroughAuthEnabled = passThroughAuthEnabled,
        sovereigntyMode = sovereigntyMode,
    )

    private fun stubMemberAndBinding(member: MembershipEntity, vararg bindings: IdentitySourceBindingEntity) {
        `when`(membershipRepository.findMembershipByIdUnscoped(member.id!!)).thenReturn(member)
        `when`(
            bindingRepository.findByInternalIdAcrossSources(member.tenantId!!, BridgeEntityType.USER, member.id!!)
        ).thenReturn(bindings.toList())
    }

    @Test
    fun `payload carries external_user_id username and password with a 5 second timeout`() {
        stubMemberAndBinding(member(), binding(1L))
        `when`(sourceRepository.findById(1L)).thenReturn(source(1L))
        `when`(
            tunnelRpc.request(anyString(), anyString(), anyOrNull(), anyOrNull())
        ).thenReturn(CompletableFuture.completedFuture(mapOf<String, Any?>("verified" to true)))

        val result = verifier.verify(11L, "plain-pw")

        assertEquals(PassThroughVerifyResult.VERIFIED, result)
        verify(tunnelRpc).request(
            eq("source-uuid-1"),
            eq("auth.verify_password"),
            argThat { payload ->
                payload.size == 3 &&
                    payload["external_user_id"] == "EMP_1001" &&
                    payload["username"] == "zhangsan" &&
                    payload["password"] == "plain-pw"
            },
            argThat { timeout -> timeout == Duration.ofSeconds(5) },
        )
    }

    @Test
    fun `picks the lowest pass-through enabled source id regardless of binding order`() {
        stubMemberAndBinding(member(), binding(5L), binding(3L))
        `when`(sourceRepository.findById(3L)).thenReturn(source(3L))
        `when`(sourceRepository.findById(5L)).thenReturn(source(5L))

        `when`(
            tunnelRpc.request(eq("source-uuid-3"), eq("auth.verify_password"), anyOrNull(), anyOrNull())
        ).thenReturn(CompletableFuture.completedFuture(mapOf<String, Any?>("verified" to true)))
        `when`(
            tunnelRpc.request(eq("source-uuid-5"), eq("auth.verify_password"), anyOrNull(), anyOrNull())
        ).thenReturn(CompletableFuture.completedFuture(mapOf<String, Any?>("verified" to true)))

        val result = verifier.verify(11L, "plain-pw")

        assertEquals(PassThroughVerifyResult.VERIFIED, result)
        verify(tunnelRpc).request(eq("source-uuid-3"), eq("auth.verify_password"), anyOrNull(), anyOrNull())
        verify(tunnelRpc, never()).request(eq("source-uuid-5"), eq("auth.verify_password"), anyOrNull(), anyOrNull())
    }

    @Test
    fun `member without a pass-through enabled source is NOT_APPLICABLE`() {
        // 源存在但未启用透传认证
        stubMemberAndBinding(member(), binding(1L))
        `when`(sourceRepository.findById(1L)).thenReturn(source(1L, passThroughAuthEnabled = false))
        assertEquals(PassThroughVerifyResult.NOT_APPLICABLE, verifier.verify(11L, "plain-pw"))

        // 源存在但已禁用
        `when`(sourceRepository.findById(1L)).thenReturn(source(1L, status = 0))
        assertEquals(PassThroughVerifyResult.NOT_APPLICABLE, verifier.verify(11L, "plain-pw"))

        // membership 不存在
        `when`(membershipRepository.findMembershipByIdUnscoped(99L)).thenReturn(null)
        assertEquals(PassThroughVerifyResult.NOT_APPLICABLE, verifier.verify(99L, "plain-pw"))

        verify(tunnelRpc, never()).request(anyString(), anyString(), anyOrNull(), anyOrNull())
    }

    @Test
    fun `uiam_master source never triggers a tunnel request`() {
        // D9：uiam_master 阶段不再回源验密——源即使仍开着透传开关也必须跳过，
        // 隧道离线时不再出现 503，而是回退本地校验（无本地凭证 → invalid_credentials）
        stubMemberAndBinding(member(), binding(1L))
        `when`(sourceRepository.findById(1L)).thenReturn(source(1L, sovereigntyMode = SovereigntyMode.UIAM_MASTER))

        assertEquals(PassThroughVerifyResult.NOT_APPLICABLE, verifier.verify(11L, "plain-pw"))
        verify(tunnelRpc, never()).request(anyString(), anyString(), anyOrNull(), anyOrNull())
    }

    @Test
    fun `tunnel offline propagates identity_source_unreachable`() {
        stubMemberAndBinding(member(), binding(1L))
        `when`(sourceRepository.findById(1L)).thenReturn(source(1L))
        `when`(
            tunnelRpc.request(eq("source-uuid-1"), eq("auth.verify_password"), anyOrNull(), anyOrNull())
        ).thenReturn(
            CompletableFuture.failedFuture(ProblemException("identity_source_unreachable", detail = "源不在线: source-uuid-1"))
        )

        val ex = assertThrows<ProblemException> { verifier.verify(11L, "plain-pw") }
        assertEquals("identity_source_unreachable", ex.code)
    }

    @Test
    fun `adapter erp_unreachable maps to identity_source_unreachable 503 not a credential failure`() {
        stubMemberAndBinding(member(), binding(1L))
        `when`(sourceRepository.findById(1L)).thenReturn(source(1L))
        `when`(
            tunnelRpc.request(eq("source-uuid-1"), eq("auth.verify_password"), anyOrNull(), anyOrNull())
        ).thenReturn(
            CompletableFuture.failedFuture(BridgeTunnelRemoteException("erp_unreachable", "ERP 连接失败"))
        )

        val ex = assertThrows<ProblemException> { verifier.verify(11L, "plain-pw") }
        assertEquals("identity_source_unreachable", ex.code)
    }

    @Test
    fun `adapter other business error is REJECTED`() {
        stubMemberAndBinding(member(), binding(1L))
        `when`(sourceRepository.findById(1L)).thenReturn(source(1L))
        `when`(
            tunnelRpc.request(eq("source-uuid-1"), eq("auth.verify_password"), anyOrNull(), anyOrNull())
        ).thenReturn(
            CompletableFuture.failedFuture(BridgeTunnelRemoteException("credential_mismatch", "口令不匹配"))
        )

        assertEquals(PassThroughVerifyResult.REJECTED, verifier.verify(11L, "plain-pw"))
    }

    @Test
    fun `verified false is REJECTED`() {
        stubMemberAndBinding(member(), binding(1L))
        `when`(sourceRepository.findById(1L)).thenReturn(source(1L))
        `when`(
            tunnelRpc.request(eq("source-uuid-1"), eq("auth.verify_password"), anyOrNull(), anyOrNull())
        ).thenReturn(CompletableFuture.completedFuture(mapOf<String, Any?>("verified" to false)))

        assertEquals(PassThroughVerifyResult.REJECTED, verifier.verify(11L, "plain-pw"))

        // verified 缺失或非布尔 true 同样 REJECTED
        `when`(
            tunnelRpc.request(eq("source-uuid-1"), eq("auth.verify_password"), anyOrNull(), anyOrNull())
        ).thenReturn(CompletableFuture.completedFuture(mapOf<String, Any?>("ok" to "yes")))
        assertEquals(PassThroughVerifyResult.REJECTED, verifier.verify(11L, "plain-pw"))
    }

    @Test
    fun `candidate from another tenant than the request context is verified by its own tenant`() {
        RequestContext.setTenant(99L, "other-tenant")

        stubMemberAndBinding(member(tenantId = 1L), binding(1L))
        `when`(sourceRepository.findById(1L)).thenReturn(source(1L))
        `when`(
            tunnelRpc.request(eq("source-uuid-1"), eq("auth.verify_password"), anyOrNull(), anyOrNull())
        ).thenReturn(CompletableFuture.completedFuture(mapOf<String, Any?>("verified" to true)))

        val result = verifier.verify(11L, "plain-pw")

        assertEquals(PassThroughVerifyResult.VERIFIED, result)
        // 绑定查询必须落在 membership 自身租户上（stub 以 1L 命中即证明），且上下文租户不被改写
        verify(bindingRepository).findByInternalIdAcrossSources(eq(1L), eq(BridgeEntityType.USER), eq(11L))
        assertEquals(99L, RequestContext.getTenantId())
    }

    @Test
    fun `missing tenant or username falls back to NOT_APPLICABLE`() {
        RequestContext.setTenant(5L, "ctx")
        `when`(membershipRepository.findMembershipByIdUnscoped(12L)).thenReturn(
            MembershipEntity(id = 12L, uuid = "member-uuid-12", tenantId = null, username = "wangwu")
        )
        assertEquals(PassThroughVerifyResult.NOT_APPLICABLE, verifier.verify(12L, "plain-pw"))
        verify(tunnelRpc, never()).request(anyString(), anyString(), anyOrNull(), anyOrNull())
        assertEquals(5L, RequestContext.getTenantId(), "必须不残留改写后的租户上下文")
    }
}
