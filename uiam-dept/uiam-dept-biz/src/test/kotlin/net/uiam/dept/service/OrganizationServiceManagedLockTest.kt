package net.uiam.dept.service

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.any
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import net.uiam.core.bridge.BridgeEntityChanged
import net.uiam.core.bridge.IBridgeWritebackHook
import net.uiam.core.bridge.ISourceManagedGuard
import net.uiam.core.bridge.SourceManagedGuard
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.dept.domain.entity.OrganizationEntity
import net.uiam.dept.domain.entity.OrgMembershipRelationEntity
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import net.uiam.dept.domain.req.CreateOrgReq
import net.uiam.dept.domain.req.UpdateOrgReq
import net.uiam.dept.repository.OrgMembershipRelationRepository
import net.uiam.dept.repository.OrganizationRepository
import net.uiam.dept.service.impl.OrganizationServiceImpl
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.test.AfterTest
import kotlin.test.assertEquals

/**
 * 组织写路径的源端托管只读锁 + 回写事件捕获测试（legacy ERP sidecar bridge Task 3）。
 *
 * 锁口径：org 侧 update/delete/moveTo(子)/merge(双方)/split；member 侧
 * addMember/removeMember/transferMember/setPrimaryOrg（组织被托管不影响 native 成员进出）。
 * 回写口径：createInternal/update/moveTo → ORG upsert（code/parent_code/leader_username/status）；
 * delete → ORG delete（code/name）；org 事件 spaceId=null（组织租户级）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class OrganizationServiceManagedLockTest {

    @Suppress("UNCHECKED_CAST")
    private val valueOps = mock(ValueOperations::class.java) as ValueOperations<String, Any>
    @Suppress("UNCHECKED_CAST")
    private val redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, Any>
    private val organizationRepository = mock(OrganizationRepository::class.java)
    private val relationRepository = mock(OrgMembershipRelationRepository::class.java)
    private val membershipBaseService = mock(IMembershipBaseService::class.java)
    private val tenantBaseService = mock(ITenantBaseService::class.java)
    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val guard: ISourceManagedGuard = SourceManagedGuard(bindingRepository)
    private val hook = mock(IBridgeWritebackHook::class.java)

    @Suppress("UNCHECKED_CAST")
    private val hookProvider = mock(ObjectProvider::class.java) as ObjectProvider<IBridgeWritebackHook>

    /** 回写事件收集（doAnswer 旁路捕获，规避 Mockito any/capture 对非空 Kotlin 参数的 null 语义） */
    private val events = mutableListOf<BridgeEntityChanged>()

    init {
        `when`(hookProvider.ifAvailable).thenReturn(hook)
        doAnswer { invocation ->
            events.add(invocation.getArgument(0))
            Unit
        }.`when`(hook).onEntityChanged(anyEvent())
    }

    private val service = OrganizationServiceImpl(
        redisTemplate,
        organizationRepository,
        relationRepository,
        membershipBaseService,
        tenantBaseService,
        sourceManagedGuard = guard,
        writebackHook = hookProvider,
    )

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
    }

    // Mockito 5 any() 对非空 Kotlin 参数返回 null 会 NPE —— elvis 占位（同 RolePrivilegeEventPublishTest 裁定）
    private fun anyOrg(): OrganizationEntity = any() ?: OrganizationEntity()

    private fun anyRelation(): OrgMembershipRelationEntity = any() ?: OrgMembershipRelationEntity()

    private fun anyEvent(): BridgeEntityChanged = any() ?: BridgeEntityChanged(
        entityType = BridgeEntityType.ORG,
        operation = BridgeWritebackOperation.UPSERT,
        tenantId = 0L,
        spaceId = null,
        internalId = 0L,
        payload = emptyMap(),
    )

    private fun org(
        id: Long,
        uuid: String = "org-$id",
        tenantId: Long = 200L,
        parentId: Long? = null,
        type: OrganizationTypeEnum = OrganizationTypeEnum.DEPARTMENT,
        code: String? = "org-$id",
        path: String? = null,
        level: Int? = null,
        name: String = "组织$id"
    ) = OrganizationEntity(
        id = id,
        uuid = uuid,
        tenantId = tenantId,
        parentId = parentId,
        type = type,
        code = code,
        name = name,
        path = path,
        level = level,
        // 实体默认 -1 会被 validateForUpdate 的配额校验拒掉，给合法正值
        quotaMaxUsers = 100,
        quotaMaxDepts = 100
    )

    private fun membershipResp(id: Long, username: String) = MembershipResp(
        id = "m-$id",
        tenantId = "t-200",
        spaceId = "s-77",
        username = username,
        memberType = "STANDARD",
        status = 1,
        isPrimary = false,
        createdAt = null,
        updatedAt = null
    )

    private fun createReq(tenantId: String, parentId: String?, code: String?) = CreateOrgReq(
        tenantId = tenantId,
        parentId = parentId,
        type = OrganizationTypeEnum.DEPARTMENT,
        code = code,
        name = "研发部",
        description = null,
        leaderId = null
    )

    private fun updateReq(name: String?) = UpdateOrgReq(
        name = name,
        description = null,
        leaderId = null,
        quotaMaxUsers = null,
        quotaMaxDepts = null,
        sortOrder = null,
        status = null
    )

    private fun capturedEvents(): List<BridgeEntityChanged> = events.toList()

    // ========== 锁：org 侧 ==========

    @Test
    fun `update delete and moveTo of a managed org throw`() {
        RequestContext.setTenant(200L, "acme")
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(organizationRepository.findOrganizationById(501L)).thenReturn(org(id = 501, code = "rd-01", name = "研发部"))
        `when`(organizationRepository.findOrganizationById(1L)).thenReturn(org(id = 1, code = "root", name = "根组织", path = "/1/", level = 0))
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.ORG, listOf(501L)))
            .thenReturn(setOf(501L))

        val updateEx = assertThrows<ProblemException> { service.update(501L, updateReq(name = "新名称")) }
        val deleteEx = assertThrows<ProblemException> { service.delete(501L) }
        val moveEx = assertThrows<ProblemException> { service.moveTo(parentId = 1L, childId = 501L) }

        assertEquals("source_managed_readonly", updateEx.code)
        assertEquals("source_managed_readonly", deleteEx.code)
        assertEquals("source_managed_readonly", moveEx.code)
        verify(organizationRepository, never()).updateOrganization(anyOrg())
    }

    @Test
    fun `merge of a managed org throws`() {
        RequestContext.setTenant(200L, "acme")
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(organizationRepository.findOrganizationById(1L)).thenReturn(org(id = 1, code = "target", name = "目标组织"))
        `when`(organizationRepository.findOrganizationById(2L)).thenReturn(org(id = 2, code = "source", name = "源组织"))
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.ORG, listOf(1L, 2L)))
            .thenReturn(setOf(2L))

        val ex = assertThrows<ProblemException> { service.merge(targetId = 1L, sourceId = 2L) }

        assertEquals("source_managed_readonly", ex.code)
        verify(organizationRepository, never()).updateOrganization(anyOrg())
    }

    // ========== 锁：member 侧 ==========

    @Test
    fun `addMember and removeMember of a managed member throw`() {
        RequestContext.setTenant(200L, "acme")
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(organizationRepository.findOrganizationById(7L)).thenReturn(org(id = 7, code = "rd-07", name = "研发部"))
        `when`(membershipBaseService.getById(42L)).thenReturn(membershipResp(42L, "bob"))
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.USER, listOf(42L)))
            .thenReturn(setOf(42L))

        val addEx = assertThrows<ProblemException> {
            service.addMember(7L, 42L, spaceId = 77L, isPrimary = false, positionTitle = null)
        }
        val removeEx = assertThrows<ProblemException> { service.removeMember(7L, 42L, 77L) }

        assertEquals("source_managed_readonly", addEx.code)
        assertEquals("source_managed_readonly", removeEx.code)
        verify(relationRepository, never()).insertRelation(anyRelation())
    }

    @Test
    fun `native member joins a synced org`() {
        RequestContext.setTenant(200L, "acme")
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(organizationRepository.findOrganizationById(7L)).thenReturn(org(id = 7, code = "rd-synced", name = "研发部"))
        `when`(membershipBaseService.getById(42L)).thenReturn(membershipResp(42L, "bob"))
        // 组织本身可以是被托管的对象——锁只在 member 侧
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.ORG, listOf(7L)))
            .thenReturn(setOf(7L))
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.USER, listOf(42L)))
            .thenReturn(emptySet())
        `when`(relationRepository.findRelation(7L, 42L)).thenReturn(null)

        service.addMember(7L, 42L, spaceId = 77L, isPrimary = false, positionTitle = null)

        verify(relationRepository).insertRelation(anyRelation())
    }

    // ========== 回写事件 ==========

    @Test
    fun `create update and moveTo publish ORG upsert with code and parent code`() {
        RequestContext.setTenant(200L, "acme")
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(hookProvider.ifAvailable).thenReturn(hook)

        // create：父组织 9（code=p-code），insertOrganization mock 补挂雪花 id
        `when`(tenantBaseService.getByUuid("t-1")).thenReturn(TenantResp(id = "t-1", internalId = 200L, code = "acme"))
        `when`(organizationRepository.findOrganizationByUuid("p-1")).thenReturn(
            org(id = 9, code = "p-code", name = "父组织", path = "/9/", level = 0)
        )
        `when`(organizationRepository.findOrganizationById(9L)).thenReturn(
            org(id = 9, code = "p-code", name = "父组织", path = "/9/", level = 0)
        )
        `when`(organizationRepository.countCodeConflicts(200L, "rd-01", null)).thenReturn(0)
        doAnswer { invocation ->
            val entity = invocation.getArgument<OrganizationEntity>(0)
            entity.id = 500L
            entity.uuid = "org-500"
            1
        }.`when`(organizationRepository).insertOrganization(anyOrg())

        service.create(createReq(tenantId = "t-1", parentId = "p-1", code = "rd-01"))

        // update：无父组织 → 不携带 parent_code
        `when`(organizationRepository.findOrganizationById(501L)).thenReturn(org(id = 501, code = "rd-01", name = "研发部"))
        `when`(organizationRepository.countCodeConflicts(200L, "rd-01", 501L)).thenReturn(0)
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.ORG, listOf(501L)))
            .thenReturn(emptySet())
        service.update(501L, updateReq(name = "新名称"))

        // moveTo：非子孙目标 3 → 子组织 2 换父，parent_code 取新父
        `when`(organizationRepository.findOrganizationById(3L)).thenReturn(org(id = 3, code = "other", name = "兄弟组织", path = "/3/", level = 1))
        `when`(organizationRepository.findOrganizationById(2L)).thenReturn(
            org(id = 2, parentId = 1L, code = "child", name = "子组织", path = "/1/2/", level = 1)
        )
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.ORG, listOf(2L)))
            .thenReturn(emptySet())
        service.moveTo(parentId = 3L, childId = 2L)

        verify(hook, times(3)).onEntityChanged(anyEvent())
        events.forEach { event ->
            assertEquals(BridgeEntityType.ORG, event.entityType)
            assertEquals(BridgeWritebackOperation.UPSERT, event.operation)
            assertEquals(200L, event.tenantId)
            assertEquals(null, event.spaceId)
        }
        // create：code + parent_code
        assertEquals("rd-01", events[0].payload["code"])
        assertEquals("p-code", events[0].payload["parent_code"])
        assertEquals(500L, events[0].internalId)
        // update：无父组织 → 不携带 parent_code 键
        assertEquals("rd-01", events[1].payload["code"])
        assertEquals(false, events[1].payload.containsKey("parent_code"))
        // moveTo：子组织换父 → parent_code = 新父 code
        assertEquals("child", events[2].payload["code"])
        assertEquals("other", events[2].payload["parent_code"])
    }

    @Test
    fun `delete publishes ORG delete`() {
        RequestContext.setTenant(200L, "acme")
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(organizationRepository.findOrganizationById(501L)).thenReturn(org(id = 501, code = "rd-01", name = "研发部"))
        `when`(organizationRepository.countChildOrganizations(501L)).thenReturn(0)
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.ORG, listOf(501L)))
            .thenReturn(emptySet())

        service.delete(501L)

        val published = capturedEvents()
        assertEquals(BridgeEntityType.ORG, published[0].entityType)
        assertEquals(BridgeWritebackOperation.DELETE, published[0].operation)
        assertEquals("rd-01", published[0].payload["code"])
        assertEquals("研发部", published[0].payload["name"])
        assertEquals(501L, published[0].internalId)
    }
}
