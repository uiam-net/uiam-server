package net.uiam.connector.core.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.anyLong
import org.mockito.Mockito.times
import org.springframework.transaction.PlatformTransactionManager
import org.springframework.transaction.TransactionDefinition
import org.springframework.transaction.support.SimpleTransactionStatus
import org.mockito.Mockito.anyString
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.connector.core.domain.entity.SocialIdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * 社交身份批量绑定（integration-scenarios 016）：
 * 迁移期 "wecom_userid ↔ membership" 清单灌入——逐条幂等
 * （BOUND/EXISTED/REBOUND/FAILED），单条失败不影响其余，治理规则见
 * docs/integration/CONNECTOR_IDENTITY_GOVERNANCE.md。
 *
 * 绑定目标口径：`connector_social_bindings.user_id` 全仓都是 identity id
 * （登录解析 / JIT 建户 / `/{type}/bind` 端点同口径），批量预绑定不得例外（R9）。
 */
class SocialBindingAdminServiceTest {

    private val identityService = mock(SocialIdentityService::class.java)
    private val membershipBaseService = mock(IMembershipBaseService::class.java)
    private val membershipInternalService = mock(IMembershipInternalService::class.java)

    private val transactionManager = mock(PlatformTransactionManager::class.java)

    private val service = SocialBindingAdminService(
        identityService = identityService,
        membershipBaseService = membershipBaseService,
        membershipInternalService = membershipInternalService,
        transactionManager = transactionManager,
    )

    @BeforeEach
    fun stubTransactionManager() {
        `when`(transactionManager.getTransaction(any())).thenAnswer { SimpleTransactionStatus() }
    }

    companion object {
        private const val TENANT_ID = 10L
        private const val MEMBERSHIP_ID = 42L
        private const val IDENTITY_ID = 700L
    }

    private fun membershipResp(
        internalId: Long,
        uuid: String,
        identityId: Long? = IDENTITY_ID,
        tenantId: Long = TENANT_ID,
    ) = MembershipResp(
        id = uuid, internalId = internalId, tenantId = "t-uuid", internalTenantId = tenantId,
        spaceId = null, internalSpaceId = null, username = "alice",
        memberType = "STANDARD", status = 1, isPrimary = false,
        internalIdentityId = identityId,
        createdAt = OffsetDateTime.now(), updatedAt = OffsetDateTime.now()
    )

    private fun membershipEntity(identityId: Long? = IDENTITY_ID) = MembershipEntity(
        id = MEMBERSHIP_ID, uuid = "m-uuid", tenantId = TENANT_ID, spaceId = 1L,
        username = "alice", status = 1, identityId = identityId,
    )

    private fun binding(id: Long, userId: Long, externalId: String) =
        SocialIdentityEntity(id = id, userId = userId, connectorType = "wecom", providerUserId = externalId)

    private fun ww(externalId: String) = SocialUserInfo(providerUserId = externalId)

    private fun byUuid(externalId: String) =
        SocialBindingAdminService.BatchItem(externalId = externalId, membershipUuid = "m-uuid")

    @Test
    fun `new binding targets the membership identity rather than the membership row`() {
        `when`(membershipBaseService.getByUuid("m-uuid")).thenReturn(membershipResp(MEMBERSHIP_ID, "m-uuid"))
        `when`(identityService.findByProviderUserId("wecom", "ww-001")).thenReturn(null)
        `when`(identityService.findByUserAndType(IDENTITY_ID, "wecom")).thenReturn(null)

        val results = service.batchBind(TENANT_ID, "wecom", listOf(byUuid("ww-001")))

        assertEquals("BOUND", results[0].status)
        verify(identityService).bind(IDENTITY_ID, "wecom", ww("ww-001"))
        verify(identityService, never()).bind(MEMBERSHIP_ID, "wecom", ww("ww-001"))
    }

    @Test
    fun `same identity existing binding is idempotent EXISTED`() {
        `when`(membershipBaseService.getByUuid("m-uuid")).thenReturn(membershipResp(MEMBERSHIP_ID, "m-uuid"))
        `when`(identityService.findByProviderUserId("wecom", "ww-001")).thenReturn(binding(1L, IDENTITY_ID, "ww-001"))

        val results = service.batchBind(TENANT_ID, "wecom", listOf(byUuid("ww-001")))

        assertEquals("EXISTED", results[0].status)
        verify(identityService, never()).bind(IDENTITY_ID, "wecom", ww("ww-001"))
        verify(identityService, never()).deleteById(anyLong())
    }

    @Test
    fun `external id held by another identity fails without preemption`() {
        `when`(membershipBaseService.getByUuid("m-uuid")).thenReturn(membershipResp(MEMBERSHIP_ID, "m-uuid"))
        `when`(identityService.findByProviderUserId("wecom", "ww-001")).thenReturn(binding(1L, 99L, "ww-001"))

        val results = service.batchBind(TENANT_ID, "wecom", listOf(byUuid("ww-001")))

        assertEquals("FAILED", results[0].status)
        assertTrue(results[0].reason!!.contains("其他成员"))
        verify(identityService, never()).deleteById(anyLong())
        verify(identityService, never()).bind(IDENTITY_ID, "wecom", ww("ww-001"))
    }

    @Test
    fun `member rebinding triggers rebind semantics on the identity`() {
        // acme 同步改绑场景：成员已绑 ww-old，现在灌入 ww-new → 解旧绑新
        `when`(membershipInternalService.getByIdentifierInTenant(TENANT_ID, "alice")).thenReturn(membershipEntity())
        `when`(identityService.findByProviderUserId("wecom", "ww-new")).thenReturn(null)
        `when`(identityService.findByUserAndType(IDENTITY_ID, "wecom")).thenReturn(binding(1L, IDENTITY_ID, "ww-old"))

        val results = service.batchBind(
            TENANT_ID, "wecom",
            listOf(SocialBindingAdminService.BatchItem(externalId = "ww-new", username = "alice"))
        )

        assertEquals("REBOUND", results[0].status)
        verify(identityService).rebind(IDENTITY_ID, "wecom", "ww-new")
        verify(identityService, never()).rebind(eq(MEMBERSHIP_ID), anyString(), anyString())
    }

    @Test
    fun `membership without identity fails`() {
        `when`(membershipBaseService.getByUuid("m-uuid")).thenReturn(membershipResp(MEMBERSHIP_ID, "m-uuid", identityId = null))

        val results = service.batchBind(TENANT_ID, "wecom", listOf(byUuid("ww-001")))

        assertEquals("FAILED", results[0].status)
        assertTrue(results[0].reason!!.contains("身份"), "实际 reason=${results[0].reason}")
        verify(identityService, never()).bind(IDENTITY_ID, "wecom", ww("ww-001"))
    }

    @Test
    fun `membership of another tenant is rejected`() {
        // 绑定目标 identity 是全局的：他租户成员一旦可被预绑定，等于把外部账号挂到对方身份上
        `when`(membershipBaseService.getByUuid("m-uuid")).thenReturn(membershipResp(MEMBERSHIP_ID, "m-uuid", tenantId = 99L))

        val results = service.batchBind(TENANT_ID, "wecom", listOf(byUuid("ww-001")))

        assertEquals("FAILED", results[0].status)
        assertEquals("成员不存在（membershipUuid/username 未命中本租户）", results[0].reason)
        verify(identityService, never()).bind(IDENTITY_ID, "wecom", ww("ww-001"))
    }

    @Test
    fun `legacy binding keyed by membership id is rebuilt under the identity and reported EXISTED`() {
        // R9 修复前的批量预绑定把 membership id 写进了 user_id（登录按 identity id 读不到）；
        // 同一份清单重导时按 identity 口径重建，对外仍是"已绑定同一人"。
        `when`(membershipBaseService.getByUuid("m-uuid")).thenReturn(membershipResp(MEMBERSHIP_ID, "m-uuid"))
        `when`(identityService.findByProviderUserId("wecom", "ww-001")).thenReturn(binding(555L, MEMBERSHIP_ID, "ww-001"))
        `when`(identityService.findByUserAndType(IDENTITY_ID, "wecom")).thenReturn(null)

        val results = service.batchBind(TENANT_ID, "wecom", listOf(byUuid("ww-001")))

        assertEquals("EXISTED", results[0].status)
        verify(identityService).deleteById(555L)
        verify(identityService).bind(IDENTITY_ID, "wecom", ww("ww-001"))
    }

    @Test
    fun `legacy binding is left untouched when the identity already has a binding of this type`() {
        // 唯一键 user_id + connector_type：归位会撞键，不自动裁决，报 FAILED 交人工
        `when`(membershipBaseService.getByUuid("m-uuid")).thenReturn(membershipResp(MEMBERSHIP_ID, "m-uuid"))
        `when`(identityService.findByProviderUserId("wecom", "ww-001")).thenReturn(binding(555L, MEMBERSHIP_ID, "ww-001"))
        `when`(identityService.findByUserAndType(IDENTITY_ID, "wecom")).thenReturn(binding(1L, IDENTITY_ID, "ww-self"))

        val results = service.batchBind(TENANT_ID, "wecom", listOf(byUuid("ww-001")))

        assertEquals("FAILED", results[0].status)
        assertTrue(results[0].reason!!.contains("人工"), "实际 reason=${results[0].reason}")
        verify(identityService, never()).deleteById(anyLong())
        verify(identityService, never()).bind(IDENTITY_ID, "wecom", ww("ww-001"))
    }

    @Test
    fun `legacy binding with a stale external id is replaced on rebind`() {
        `when`(membershipBaseService.getByUuid("m-uuid")).thenReturn(membershipResp(MEMBERSHIP_ID, "m-uuid"))
        `when`(identityService.findByProviderUserId("wecom", "ww-new")).thenReturn(null)
        `when`(identityService.findByUserAndType(IDENTITY_ID, "wecom")).thenReturn(null)
        `when`(identityService.findByUserAndType(MEMBERSHIP_ID, "wecom")).thenReturn(binding(555L, MEMBERSHIP_ID, "ww-old"))

        val results = service.batchBind(TENANT_ID, "wecom", listOf(byUuid("ww-new")))

        assertEquals("REBOUND", results[0].status)
        verify(identityService).deleteById(555L)
        verify(identityService).rebind(IDENTITY_ID, "wecom", "ww-new")
    }

    @Test
    fun `stale legacy row is cleaned even when the identity already has a binding`() {
        // 修复前的误键行与 identity 口径的绑定并存：换绑时旧行仍占着 ww-old，必须一并清掉，
        // 否则"重导一次即修复"不成立，且 ww-old 会被永久占住
        `when`(membershipBaseService.getByUuid("m-uuid")).thenReturn(membershipResp(MEMBERSHIP_ID, "m-uuid"))
        `when`(identityService.findByProviderUserId("wecom", "ww-new")).thenReturn(null)
        `when`(identityService.findByUserAndType(IDENTITY_ID, "wecom")).thenReturn(binding(1L, IDENTITY_ID, "ww-self"))
        `when`(identityService.findByUserAndType(MEMBERSHIP_ID, "wecom")).thenReturn(binding(555L, MEMBERSHIP_ID, "ww-old"))

        val results = service.batchBind(TENANT_ID, "wecom", listOf(byUuid("ww-new")))

        assertEquals("REBOUND", results[0].status)
        verify(identityService).deleteById(555L)
        verify(identityService).rebind(IDENTITY_ID, "wecom", "ww-new")
    }

    @Test
    fun `blank external id fails before touching any collaborator`() {
        val results = service.batchBind(TENANT_ID, "wecom", listOf(byUuid(" ")))

        assertEquals("FAILED", results[0].status)
        assertEquals("externalId 不能为空", results[0].reason)
        verifyNoInteractions(membershipBaseService, membershipInternalService, identityService)
    }

    @Test
    fun `unknown membership fails but does not affect other items`() {
        `when`(membershipBaseService.getByUuid("no-such")).thenReturn(null)
        `when`(membershipInternalService.getByIdentifierInTenant(TENANT_ID, "alice")).thenReturn(membershipEntity())
        `when`(identityService.findByProviderUserId("wecom", "ww-y")).thenReturn(null)

        val results = service.batchBind(
            TENANT_ID, "wecom",
            listOf(
                SocialBindingAdminService.BatchItem(externalId = "ww-x", membershipUuid = "no-such"),
                SocialBindingAdminService.BatchItem(externalId = "ww-y", username = "alice")
            )
        )

        assertEquals("FAILED", results[0].status)
        assertEquals("成员不存在（membershipUuid/username 未命中本租户）", results[0].reason)
        assertEquals("BOUND", results[1].status)
        verify(identityService).bind(IDENTITY_ID, "wecom", ww("ww-y"))
    }

    @Test
    fun `batch size is capped and an empty list is rejected as validation_error`() {
        // 调用方可修正的入参错误：原裸 require 在统一出口下落 500，现为 400 validation_error
        val oversized = assertThrows(ProblemException::class.java) {
            service.batchBind(TENANT_ID, "wecom", (1..501).map { SocialBindingAdminService.BatchItem(externalId = "e$it") })
        }
        assertEquals("validation_error", oversized.code)
        assertEquals("单批最多 500 条，请分批调用", oversized.detail)

        val empty = assertThrows(ProblemException::class.java) {
            service.batchBind(TENANT_ID, "wecom", emptyList())
        }
        assertEquals("validation_error", empty.code)
        assertEquals("绑定清单不能为空", empty.detail)

        verifyNoInteractions(transactionManager)
    }

    // ================================ R17：逐条独立事务 ================================
    //
    // batchBind 此前整批一个事务：某条在事务内抛异常（唯一键冲突等）会把共享事务标记为仅回滚，
    // 外层 catch 虽然记下了 FAILED 并继续，提交时整批仍被回滚并以 500 结束——「单条失败不影响其余」不成立。

    private fun stubThreeDistinctMembers() {
        `when`(membershipBaseService.getByUuid("m-1")).thenReturn(membershipResp(1L, "m-1", identityId = 701L))
        `when`(membershipBaseService.getByUuid("m-2")).thenReturn(membershipResp(2L, "m-2", identityId = 702L))
        `when`(membershipBaseService.getByUuid("m-3")).thenReturn(membershipResp(3L, "m-3", identityId = 703L))
        `when`(identityService.findByUserAndType(anyLong(), anyString())).thenReturn(null)
    }

    private fun threeItems() = listOf("m-1", "m-2", "m-3").mapIndexed { index, uuid ->
        SocialBindingAdminService.BatchItem(externalId = "ext-${index + 1}", membershipUuid = uuid)
    }

    @Test
    fun `an item failing inside its transaction rolls back only itself and the rest still commit`() {
        stubThreeDistinctMembers()
        `when`(identityService.findByProviderUserId("wecom", "ext-1")).thenReturn(null)
        `when`(identityService.findByProviderUserId("wecom", "ext-2")).thenThrow(IllegalStateException("unique key violated"))
        `when`(identityService.findByProviderUserId("wecom", "ext-3")).thenReturn(null)

        val results = service.batchBind(TENANT_ID, "wecom", threeItems())

        assertEquals(listOf("BOUND", "FAILED", "BOUND"), results.map { it.status })
        assertEquals("unique key violated", results[1].reason)
        verify(identityService, never()).bind(702L, "wecom", ww("ext-2"))
        // 第二条的写入被回滚，第一、三条各自提交
        verify(transactionManager).rollback(any())
        verify(transactionManager, times(2)).commit(any())
    }

    @Test
    fun `every item runs in its own requires new transaction`() {
        stubThreeDistinctMembers()
        `when`(identityService.findByProviderUserId(anyString(), anyString())).thenReturn(null)

        service.batchBind(TENANT_ID, "wecom", threeItems())

        val definitions = ArgumentCaptor.forClass(TransactionDefinition::class.java)
        verify(transactionManager, times(3)).getTransaction(definitions.capture())
        // REQUIRES_NEW：即便将来有调用方把 batchBind 包进外层事务，条目之间也互不牵连
        assertTrue(definitions.allValues.all { it.propagationBehavior == TransactionDefinition.PROPAGATION_REQUIRES_NEW })
    }
}
