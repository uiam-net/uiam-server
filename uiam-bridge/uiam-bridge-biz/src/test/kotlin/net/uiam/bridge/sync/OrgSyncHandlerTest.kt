package net.uiam.bridge.sync

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argThat
import org.mockito.kotlin.eq
import org.springframework.transaction.PlatformTransactionManager
import org.springframework.transaction.TransactionStatus
import org.springframework.transaction.support.TransactionTemplate
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.dept.domain.req.CreateOrgReq
import net.uiam.dept.domain.req.UpdateOrgReq
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.dept.service.IOrganizationService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * OrgSyncHandler + OrgRefRepair 单测：
 *
 * - 父组织未同步：先落 pending 列，创建为 DEPARTMENT 根节点；repair pass 解析后 moveTo 回填；
 * - 主管（user 绑定）后到：repair pass 把 membership uuid 回填到组织 leader；
 * - 负载哈希未变 + 无 pending → UNCHANGED 短路；
 * - hybrid 下 managed_by_source = false → SKIPPED_CLAIMED；
 * - 同 code 存量组织被接管（adoption）而非重复创建。
 *
 * @author UIAM Team
 */
class OrgSyncHandlerTest {

    private val txManager = mock(PlatformTransactionManager::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val organizationService = mock(IOrganizationService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)

    private val bindingSupport = BridgeBindingSupport(bindingRepository)
    private val runner = BridgeSyncRunner(txManager, tenantRepository)
    private val repair = OrgRefRepair(bindingRepository, organizationService, membershipRepository, runner)
    private val handler = OrgSyncHandler(bindingSupport, organizationService, membershipRepository, tenantRepository)

    init {
        // Spring 7 TransactionCallback 参数带 @NonNull：mock 的事务管理器须返回非 null status
        `when`(txManager.getTransaction(any())).thenReturn(mock(TransactionStatus::class.java))
        `when`(tenantRepository.findTenantById(1L)).thenReturn(
            TenantEntity(id = 1L, uuid = "tenant-uuid-1", code = "acme", name = "Acme"),
        )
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
    )

    private fun item(
        externalId: String = "dept-1",
        parentExternalId: String? = "parent-1",
    ): MutableMap<String, Any?> = mutableMapOf(
        "external_id" to externalId,
        "parent_external_id" to parentExternalId,
        "code" to "D01",
        "name" to "研发部",
        "sort_order" to 3,
    )

    /** stub insert：模拟仓储 prepareForInsert 生成内部 id，便于断言/复用落库实体 */
    private fun stubInsert(assignedId: Long = 555L): MutableList<IdentitySourceBindingEntity> {
        val inserted = mutableListOf<IdentitySourceBindingEntity>()
        `when`(bindingRepository.insert(anyOrNull())).thenAnswer { invocation ->
            val entity = invocation.getArgument<IdentitySourceBindingEntity>(0)
            entity.id = assignedId
            inserted += entity
            1
        }
        return inserted
    }

    private fun org(
        internalId: Long,
        uuid: String = "01980000-0000-7000-8000-0000000000${internalId % 1000}",
        name: String = "研发部",
        internalParentId: Long? = null,
        sortOrder: Int? = 3,
        status: Int? = 1,
    ) = OrganizationResp(
        id = uuid,
        internalId = internalId,
        tenantId = "tenant-uuid-1",
        internalTenantId = 1L,
        parentId = null,
        internalParentId = internalParentId,
        type = net.uiam.dept.domain.enums.OrganizationTypeEnum.DEPARTMENT,
        code = "D01",
        name = name,
        description = null,
        leaderId = null,
        internalLeaderId = null,
        parentPath = null,
        treePath = null,
        path = null,
        level = null,
        sortOrder = sortOrder,
        status = status,
        quotaMaxUsers = null,
        quotaMaxDepts = null,
        createdAt = null,
        updatedAt = null,
    )

    private fun binding(
        id: Long,
        internalId: Long?,
        payloadHash: String? = null,
        pendingParent: String? = null,
        pendingLeader: String? = null,
        managedBySource: Boolean = true,
        externalId: String = "dept-1",
    ) = IdentitySourceBindingEntity(
        id = id,
        uuid = "binding-$id",
        tenantId = 1L,
        spaceId = 9L,
        sourceId = 1L,
        entityType = BridgeEntityType.ORG,
        externalId = externalId,
        internalId = internalId,
        managedBySource = managedBySource,
        payloadHash = payloadHash,
        pendingParentExternalId = pendingParent,
        pendingLeaderExternalId = pendingLeader,
    )

    // ================================ 创建 + 两阶段修复 ================================

    @Test
    fun `org with an unsynced parent is created as root and re-parented by the repair pass`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "dept-1")).thenReturn(null)
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "parent-1")).thenReturn(null)
        `when`(organizationService.getByCode(1L, "D01")).thenReturn(null)
        val inserted = stubInsert()
        val createReqs = mutableListOf<CreateOrgReq>()
        `when`(organizationService.create(any())).thenAnswer { invocation ->
            createReqs += invocation.getArgument<CreateOrgReq>(0)
            // 父未解析 → 根节点（parentId = null）；parent_external_id 存在 → DEPARTMENT
            org(100L)
        }

        val outcome = handler.upsert(source, item())

        assertEquals(BridgeUpsertOutcome.CREATED, outcome)
        val createReq = createReqs.single()
        assertEquals(null, createReq.parentId)
        assertEquals(net.uiam.dept.domain.enums.OrganizationTypeEnum.DEPARTMENT, createReq.type)
        assertEquals("tenant-uuid-1", createReq.tenantId)
        assertEquals("研发部", createReq.name)
        assertEquals(3, createReq.sortOrder)
        val bindingEntity = inserted.single()
        assertEquals(100L, bindingEntity.internalId)
        assertEquals("parent-1", bindingEntity.pendingParentExternalId)
        // 哈希随插入落库（insertBinding 已带 payloadHash/lastSyncedAt，创建路径无需二次 markSynced）
        assertEquals(bindingSupport.payloadHash(item()), bindingEntity.payloadHash)

        // ===== repair pass：父组织绑定就绪后 moveTo 回填 =====
        val childBinding = bindingEntity
        `when`(bindingRepository.listWithPendingRefs(1L, BridgeEntityType.ORG)).thenReturn(listOf(childBinding))
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "parent-1"))
            .thenReturn(binding(id = 400L, internalId = 200L, externalId = "parent-1"))
        `when`(organizationService.getById(100L)).thenReturn(org(100L, internalParentId = null))

        repair.repair(source)

        verify(organizationService).moveTo(200L, 100L)
        verify(bindingRepository).setPendingRefs(555L, null, null)
    }

    @Test
    fun `leader arriving later is backfilled onto the organization`() {
        val pending = binding(id = 556L, internalId = 100L, pendingLeader = "emp-1")
        `when`(bindingRepository.listWithPendingRefs(1L, BridgeEntityType.ORG)).thenReturn(listOf(pending))
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.USER, "emp-1"))
            .thenReturn(IdentitySourceBindingEntity(id = 410L, internalId = 77L, entityType = BridgeEntityType.USER, externalId = "emp-1"))
        `when`(membershipRepository.findMembershipUuidById(77L)).thenReturn("member-uuid-77")
        `when`(organizationService.getById(100L)).thenReturn(org(100L, name = "研发部", sortOrder = 3, status = 1))

        repair.repair(source)

        verify(organizationService).update(
            eq(100L),
            argThat { updateReq: UpdateOrgReq ->
                updateReq.leaderId == "member-uuid-77" && updateReq.name == "研发部" && updateReq.sortOrder == 3 && updateReq.status == 1
            },
        )
        verify(bindingRepository).setPendingRefs(556L, null, null)
    }

    // ================================ 共享规则 ================================

    @Test
    fun `unchanged payload hash short-circuits`() {
        val existing = binding(id = 600L, internalId = 100L, payloadHash = bindingSupport.payloadHash(item()))
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "dept-1")).thenReturn(existing)

        val outcome = handler.upsert(source, item())

        assertEquals(BridgeUpsertOutcome.UNCHANGED, outcome)
        verify(organizationService, never()).create(any())
        verify(organizationService, never()).update(anyLong(), any())
        verify(bindingRepository, never()).markSynced(anyLong(), anyOrNull(), any())
    }

    @Test
    fun `claimed org in hybrid is skipped_claimed`() {
        val hybridSource = IdentitySourceEntity(
            id = 1L, uuid = "src", tenantId = 1L, type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
            status = 1, spaceId = 9L, sovereigntyMode = SovereigntyMode.HYBRID,
        )
        val claimed = binding(id = 601L, internalId = 100L, managedBySource = false)
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "dept-1")).thenReturn(claimed)

        val outcome = handler.upsert(hybridSource, item())

        assertEquals(BridgeUpsertOutcome.SKIPPED_CLAIMED, outcome)
        verify(organizationService, never()).update(anyLong(), any())
        verify(bindingRepository, never()).markSynced(anyLong(), anyOrNull(), any())
    }

    @Test
    fun `existing org with the same code is adopted instead of duplicated`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "dept-1")).thenReturn(null)
        `when`(organizationService.getByCode(1L, "D01")).thenReturn(org(internalId = 42L, uuid = "org-uuid-42"))
        `when`(bindingRepository.findBoundInternalIds(1L, BridgeEntityType.ORG, listOf(42L))).thenReturn(emptySet())
        val inserted = stubInsert()
        `when`(organizationService.getById(42L)).thenReturn(org(42L, name = "旧名", internalParentId = null))
        `when`(organizationService.update(eq(42L), any())).thenReturn(org(42L))

        val outcome = handler.upsert(source, item(parentExternalId = null))

        assertEquals(BridgeUpsertOutcome.UPDATED, outcome)
        verify(organizationService, never()).create(any())
        verify(organizationService).update(
            eq(42L),
            argThat { updateReq: UpdateOrgReq -> updateReq.name == "研发部" && updateReq.sortOrder == 3 },
        )
        val adopted = inserted.single()
        assertEquals(42L, adopted.internalId)
        assertEquals(true, adopted.managedBySource)
    }

    @Test
    fun `org bound to another source fails the item`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "dept-1")).thenReturn(null)
        `when`(organizationService.getByCode(1L, "D01")).thenReturn(org(internalId = 42L))
        `when`(bindingRepository.findBoundInternalIds(1L, BridgeEntityType.ORG, listOf(42L))).thenReturn(setOf(42L))

        val ex = assertThrows<ProblemException> { handler.upsert(source, item(parentExternalId = null)) }

        assertEquals("validation_error", ex.code)
        assertEquals("同自然键对象已由其他身份源托管", ex.message)
        verify(organizationService, never()).update(anyLong(), any())
    }

    @Test
    fun `row claimed by another source is not adopted`() {
        // 另一源已 claim 的对象（managed_by_source = false）同样是绑定：接管判定必须可见
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "dept-1")).thenReturn(null)
        `when`(organizationService.getByCode(1L, "D01")).thenReturn(org(internalId = 42L))
        `when`(bindingRepository.findBoundInternalIds(1L, BridgeEntityType.ORG, listOf(42L))).thenReturn(setOf(42L))

        val ex = assertThrows<ProblemException> { handler.upsert(source, item(parentExternalId = null)) }

        assertEquals("validation_error", ex.code)
        assertEquals("同自然键对象已由其他身份源托管", ex.message)
        verify(bindingRepository, never()).insert(anyOrNull())
        verify(organizationService, never()).update(anyLong(), any())
        verify(organizationService, never()).create(any())
    }

    @Test
    fun `missing required keys fail the item with validation_error`() {
        val ex = assertThrows<ProblemException> { handler.upsert(source, mapOf("external_id" to "dept-1")) }
        assertEquals("validation_error", ex.code)
    }
}
