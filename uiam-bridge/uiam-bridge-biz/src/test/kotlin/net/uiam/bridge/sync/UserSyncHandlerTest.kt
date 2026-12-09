package net.uiam.bridge.sync

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argThat
import org.mockito.kotlin.eq
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.attribute.IMembershipAttributeValuesService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.dept.service.IOrganizationService
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.repository.AttributeRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * UserSyncHandler 单测：
 *
 * - 新用户带 external_id 与画像字段落库（avatar/position 经 updateMembership 持久化）；
 * - custom_attributes 按 field_key → 字段 uuid 翻译后经 replaceFieldValues 写入；
 * - status=disabled 走级联状态更新（membershipBaseService.update(id, null, 0)）；
 * - 组织关系：缺的补 addMember（主组织 isPrimary）、源端绑定的过期关系 removeMember；
 * - 未知组织 external_id 在成员创建前失败（external_mapping_not_found）；
 * - 原生用户名冲突：条目失败带底层 code，不落绑定（adoption 不吞并冲突）。
 *
 * @author UIAM Team
 */
class UserSyncHandlerTest {

    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val membershipInternalService = mock(IMembershipInternalService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val membershipBaseService = mock(IMembershipBaseService::class.java)
    private val attributeValuesService = mock(IMembershipAttributeValuesService::class.java)
    private val organizationService = mock(IOrganizationService::class.java)
    private val attributeRepository = mock(AttributeRepository::class.java)

    private val bindingSupport = BridgeBindingSupport(bindingRepository)
    private val handler = UserSyncHandler(
        bindingSupport,
        membershipInternalService,
        membershipRepository,
        membershipBaseService,
        attributeValuesService,
        organizationService,
        attributeRepository,
    )

    private val source = IdentitySourceEntity(
        id = 1L,
        uuid = "01980000-0000-7000-8000-00000000aa01",
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        spaceId = 9L,
    )

    private fun item(): MutableMap<String, Any?> = mutableMapOf(
        "external_id" to "e1",
        "username" to "zhangsan",
        "display_name" to "张三",
        "email" to "zhangsan@corp.example",
        "phone" to "13800000000",
        "avatar_url" to "https://erp.example/avatar/e1.png",
        "position_code" to "P5",
        "position_name" to "高级工程师",
    )

    private fun member(id: Long = 11L, username: String = "zhangsan") = MembershipEntity(
        id = id,
        uuid = "member-uuid-$id",
        tenantId = 1L,
        spaceId = 9L,
        username = username,
        displayName = "旧名",
    )

    private fun binding(
        id: Long,
        internalId: Long?,
        payloadHash: String? = null,
        externalId: String = "e1",
        entityType: BridgeEntityType = BridgeEntityType.USER,
        managedBySource: Boolean = true,
    ) = IdentitySourceBindingEntity(
        id = id,
        uuid = "binding-$id",
        tenantId = 1L,
        spaceId = 9L,
        sourceId = 1L,
        entityType = entityType,
        externalId = externalId,
        internalId = internalId,
        managedBySource = managedBySource,
        payloadHash = payloadHash,
    )

    private fun orgResp(internalId: Long) = OrganizationResp(
        id = "org-uuid-$internalId",
        internalId = internalId,
        tenantId = "tenant-uuid-1",
        internalTenantId = 1L,
        parentId = null,
        internalParentId = null,
        type = null,
        code = "D$internalId",
        name = "组织$internalId",
        description = null,
        leaderId = null,
        internalLeaderId = null,
        parentPath = null,
        treePath = null,
        path = null,
        level = null,
        sortOrder = null,
        status = null,
        quotaMaxUsers = null,
        quotaMaxDepts = null,
        createdAt = null,
        updatedAt = null,
    )

    private fun stubInsert(): MutableList<IdentitySourceBindingEntity> {
        val inserted = mutableListOf<IdentitySourceBindingEntity>()
        `when`(bindingRepository.insert(anyOrNull())).thenAnswer { invocation ->
            val entity = invocation.getArgument<IdentitySourceBindingEntity>(0)
            entity.id = 700L
            inserted += entity
            1
        }
        return inserted
    }

    // ================================ 创建 ================================

    @Test
    fun `new user is created with external_id and profile fields`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.USER, "e1")).thenReturn(null)
        `when`(membershipInternalService.getByExternalId(1L, "e1")).thenReturn(null)
        val inserted = stubInsert()
        val created = mutableListOf<MembershipEntity>()
        `when`(
            membershipInternalService.createWithProfile(anyLong(), anyLong(), any(), anyOrNull(), anyOrNull(), anyOrNull(), any(), anyOrNull()),
        ).thenAnswer { invocation ->
            val entity = MembershipEntity(
                id = 11L,
                uuid = "member-uuid-11",
                tenantId = invocation.getArgument(0),
                spaceId = invocation.getArgument(1),
                username = invocation.getArgument(2),
                email = invocation.getArgument(3),
                phone = invocation.getArgument(4),
                displayName = invocation.getArgument(5),
                memberType = invocation.getArgument(6),
                externalId = invocation.getArgument(7),
            )
            created += entity
            entity
        }

        val outcome = handler.upsert(source, item())

        assertEquals(BridgeUpsertOutcome.CREATED, outcome)
        val entity = created.single()
        assertEquals(1L, entity.tenantId)
        assertEquals(9L, entity.spaceId)
        assertEquals("zhangsan", entity.username)
        assertEquals("zhangsan@corp.example", entity.email)
        assertEquals("13800000000", entity.phone)
        assertEquals("张三", entity.displayName)
        assertEquals(MembershipEntity.MEMBER_TYPE_STANDARD, entity.memberType)
        assertEquals("e1", entity.externalId)
        // avatar / position 由 updateMembership 二段持久化
        verify(membershipRepository).updateMembership(
            argThat { m: MembershipEntity -> m.avatarUrl == "https://erp.example/avatar/e1.png" && m.positionCode == "P5" && m.positionName == "高级工程师" },
        )
        val bindingEntity = inserted.single()
        assertEquals(11L, bindingEntity.internalId)
        assertEquals("e1", bindingEntity.externalId)
        assertEquals(true, bindingEntity.managedBySource)
        assertEquals(bindingSupport.payloadHash(item()), bindingEntity.payloadHash)
    }

    @Test
    fun `custom_attributes are mapped from field key to field uuid and written through replaceFieldValues`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.USER, "e1")).thenReturn(null)
        `when`(membershipInternalService.getByExternalId(1L, "e1")).thenReturn(null)
        stubInsert()
        `when`(membershipInternalService.createWithProfile(anyLong(), anyLong(), any(), anyOrNull(), anyOrNull(), anyOrNull(), any(), anyOrNull()))
            .thenReturn(member())
        `when`(attributeRepository.findByFieldKey(1L, 9L, "dept_level"))
            .thenReturn(AttributeEntity(id = 5L, uuid = "attr-uuid-5", fieldKey = "dept_level"))

        val payload = item().apply { put("custom_attributes", mapOf("dept_level" to "P5")) }
        val outcome = handler.upsert(source, payload)

        assertEquals(BridgeUpsertOutcome.CREATED, outcome)
        verify(attributeValuesService).replaceFieldValues(
            eq(1L),
            eq(9L),
            eq(11L),
            argThat { values -> values.size == 1 && values.containsKey("attr-uuid-5") && values["attr-uuid-5"] == "P5" },
            eq(emptyList()),
        )
    }

    @Test
    fun `disabled status goes through the cascading status update`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.USER, "e1")).thenReturn(null)
        `when`(membershipInternalService.getByExternalId(1L, "e1")).thenReturn(null)
        stubInsert()
        `when`(membershipInternalService.createWithProfile(anyLong(), anyLong(), any(), anyOrNull(), anyOrNull(), anyOrNull(), any(), anyOrNull()))
            .thenReturn(member())

        val payload = item().apply { put("status", "disabled") }
        val outcome = handler.upsert(source, payload)

        assertEquals(BridgeUpsertOutcome.CREATED, outcome)
        // 状态最后落：updateMembership（画像）在前，级联状态更新在后
        val order = inOrder(membershipRepository, membershipBaseService)
        order.verify(membershipRepository).updateMembership(anyOrNull())
        order.verify(membershipBaseService).update(11L, null, 0)
    }

    // ================================ 组织关系 ================================

    @Test
    fun `org relations are added and stale source-bound ones removed`() {
        // 现有绑定（hash 不同 → 更新路径）
        val existing = binding(id = 700L, internalId = 11L, payloadHash = "stale-hash")
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.USER, "e1")).thenReturn(existing)
        `when`(membershipRepository.findMembershipById(11L)).thenReturn(member())
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "A")).thenReturn(binding(id = 810L, internalId = 101L, externalId = "A", entityType = BridgeEntityType.ORG))
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "B")).thenReturn(binding(id = 811L, internalId = 102L, externalId = "B", entityType = BridgeEntityType.ORG))
        // 当前组织：B（保留）、C（源端绑定、已从条目移除 → 删）、D（非源端绑定 → 保留不动）
        `when`(organizationService.getOrganizationsByMembership(11L, 9L))
            .thenReturn(listOf(orgResp(102L), orgResp(103L), orgResp(104L)))
        `when`(bindingRepository.findByInternalIds(eq(1L), eq(BridgeEntityType.ORG), any()))
            .thenReturn(
                mapOf(
                    102L to binding(id = 811L, internalId = 102L, externalId = "B", entityType = BridgeEntityType.ORG),
                    103L to binding(id = 812L, internalId = 103L, externalId = "C", entityType = BridgeEntityType.ORG),
                ),
            )

        val payload = item().apply {
            put("org_external_ids", listOf("A", "B"))
            put("primary_org_external_id", "A")
        }
        val outcome = handler.upsert(source, payload)

        assertEquals(BridgeUpsertOutcome.UPDATED, outcome)
        verify(organizationService).addMember(101L, 11L, 9L, true)
        verify(organizationService, never()).addMember(eq(102L), anyLong(), anyLong(), any(), anyOrNull())
        verify(organizationService).removeMember(103L, 11L, 9L)
        verify(organizationService, never()).removeMember(eq(104L), anyLong(), anyLong())
        verify(organizationService).setPrimaryOrg(11L, 101L, 9L)
        verify(membershipRepository).updateMembership(
            argThat { m: MembershipEntity -> m.username == "zhangsan" && m.displayName == "张三" },
        )
        verify(bindingRepository).markSynced(eq(700L), anyOrNull(), any())
    }

    // ================================ 主组织独立于列表（ERP 语义） ================================

    @Test
    fun `primary org outside org_external_ids is joined and promoted`() {
        val existing = binding(id = 705L, internalId = 11L, payloadHash = "stale")
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.USER, "e1")).thenReturn(existing)
        `when`(membershipRepository.findMembershipById(11L)).thenReturn(member())
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "A")).thenReturn(binding(id = 820L, internalId = 101L, externalId = "A", entityType = BridgeEntityType.ORG))
        // 主组织 P 不在 org_external_ids 里
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "P")).thenReturn(binding(id = 821L, internalId = 105L, externalId = "P", entityType = BridgeEntityType.ORG))
        `when`(organizationService.getOrganizationsByMembership(11L, 9L)).thenReturn(emptyList())
        `when`(bindingRepository.findByInternalIds(eq(1L), eq(BridgeEntityType.ORG), any())).thenReturn(emptyMap())

        val payload = item().apply {
            put("org_external_ids", listOf("A"))
            put("primary_org_external_id", "P")
        }
        val outcome = handler.upsert(source, payload)

        assertEquals(BridgeUpsertOutcome.UPDATED, outcome)
        // P 并入期望集合：先建关系（isPrimary=true）再提升主组织，setPrimaryOrg 不会因缺关系失败
        verify(organizationService).addMember(101L, 11L, 9L, false)
        verify(organizationService).addMember(105L, 11L, 9L, true)
        verify(organizationService).setPrimaryOrg(11L, 105L, 9L)
    }

    // ================================ 失败路径 ================================

    @Test
    fun `unknown org external id fails the item before the member is created`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ORG, "nope")).thenReturn(null)

        val payload = item().apply { put("org_external_ids", listOf("nope")) }
        val ex = assertThrows<ProblemException> { handler.upsert(source, payload) }

        assertEquals("external_mapping_not_found", ex.code)
        verify(membershipInternalService, never()).createWithProfile(anyLong(), anyLong(), any(), anyOrNull(), anyOrNull(), anyOrNull(), any(), anyOrNull())
        verify(bindingRepository, never()).insert(anyOrNull())
    }

    @Test
    fun `collision with a native username fails with the underlying code and adopts nothing`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.USER, "e1")).thenReturn(null)
        // 无同 external_id 存量成员（adoption 不命中），创建时用户名冲突
        `when`(membershipInternalService.getByExternalId(1L, "e1")).thenReturn(null)
        `when`(
            membershipInternalService.createWithProfile(anyLong(), anyLong(), any(), anyOrNull(), anyOrNull(), anyOrNull(), any(), anyOrNull()),
        ).thenThrow(ProblemException("member_username_conflict", detail = "用户名已存在"))

        val ex = assertThrows<ProblemException> { handler.upsert(source, item()) }

        assertEquals("member_username_conflict", ex.code)
        verify(bindingRepository, never()).insert(anyOrNull())
        verify(membershipRepository, never()).updateMembership(anyOrNull())
    }
}
