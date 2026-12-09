package net.uiam.dept.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.dept.domain.entity.OrganizationEntity
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import net.uiam.dept.domain.req.CreateOrgReq
import net.uiam.dept.domain.req.UpdateOrgReq
import net.uiam.dept.repository.OrgMembershipRelationRepository
import net.uiam.dept.repository.OrganizationRepository
import net.uiam.dept.service.impl.OrganizationServiceImpl
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * R18 第二波：OrganizationServiceImpl 服务层裸异常换接 throwError 的错误契约单测
 * （纯 Mockito，不连库、不起 Spring 上下文）。
 *
 * 钉死三类行为变化：
 * - 按 uuid/内部 id 查不到 → 专用 NOT_FOUND 码（tenant_not_found / organization_not_found）；
 * - 已存在（代码重复）→ resource_already_exists（409）；树结构状态冲突（深度超限、
 *   移入子孙、有子节点不能删）→ operation_not_allowed（400）；
 * - 请求字段语义校验 → validation_error（400）；
 * - 跨租户合并守卫 → tenant_mismatch（403，与 BaseController.validateTenantAccess 同码）。
 */
class OrganizationServiceErrorContractTest {

    @Suppress("UNCHECKED_CAST")
    private val valueOps = mock(ValueOperations::class.java) as ValueOperations<String, Any>
    @Suppress("UNCHECKED_CAST")
    private val redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, Any>
    private val organizationRepository = mock(OrganizationRepository::class.java)
    private val relationRepository = mock(OrgMembershipRelationRepository::class.java)
    private val membershipBaseService = mock(IMembershipBaseService::class.java)
    private val tenantBaseService = mock(ITenantBaseService::class.java)

    private val service = OrganizationServiceImpl(
        redisTemplate,
        organizationRepository,
        relationRepository,
        membershipBaseService,
        tenantBaseService
    )

    @BeforeEach
    fun setUp() {
        // getEntityById 先查 Redis 缓存：默认缓存未命中（get 返回 null），set/delete 为 no-op
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
    }

    private fun assertBusinessError(
        errorCode: ErrorCodeEnum,
        expectedDetailFragment: String? = null,
        block: () -> Unit
    ): ProblemException {
        val exception = assertThrows(ProblemException::class.java, block)
        assertEquals(errorCode.problemCode, exception.code)
        if (expectedDetailFragment != null) {
            assertTrue(
                (exception.detail ?: "").contains(expectedDetailFragment),
                "detail 应包含「$expectedDetailFragment」，实际: ${exception.detail}"
            )
        }
        return exception
    }

    private fun tenant(uuid: String, internalId: Long) = TenantResp(id = uuid, internalId = internalId, code = "acme")

    /** CreateOrgReq 必填参数补齐（description/leaderId 无默认值），测试只关心核心字段。 */
    private fun createReq(
        tenantId: String,
        parentId: String? = null,
        code: String? = "rd-01"
    ) = CreateOrgReq(
        tenantId = tenantId,
        parentId = parentId,
        type = OrganizationTypeEnum.DEPARTMENT,
        code = code,
        name = "研发部",
        description = null,
        leaderId = null
    )

    /** UpdateOrgReq 全参数（无默认值），测试只关心 name。 */
    private fun updateReq(name: String? = null) = UpdateOrgReq(
        name = name,
        description = null,
        leaderId = null,
        quotaMaxUsers = null,
        quotaMaxDepts = null,
        sortOrder = null,
        status = null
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
        level = level
    )

    // ========== create（POST /admv1/organizations 直通服务层） ==========

    @Test
    fun `create with unknown tenant uuid fails tenant_not_found`() {
        `when`(tenantBaseService.getByUuid("t-unknown")).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.TENANT_NOT_FOUND, "无效的租户") {
            service.create(createReq(tenantId = "t-unknown", parentId = null, code = "rd-01"))
        }
    }

    @Test
    fun `create with unknown parent uuid fails organization_not_found`() {
        `when`(tenantBaseService.getByUuid("t-1")).thenReturn(tenant("t-1", 200L))
        `when`(organizationRepository.findOrganizationByUuid("p-unknown")).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在") {
            service.create(createReq(tenantId = "t-1", parentId = "p-unknown", code = "rd-01"))
        }
    }

    @Test
    fun `create with duplicate code fails resource_already_exists`() {
        `when`(tenantBaseService.getByUuid("t-1")).thenReturn(tenant("t-1", 200L))
        `when`(organizationRepository.countCodeConflicts(200L, "rd-01", null)).thenReturn(1)

        val exception = assertBusinessError(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS) {
            service.create(createReq(tenantId = "t-1", parentId = null, code = "rd-01"))
        }
        assertEquals("组织代码已存在: rd-01", exception.detail)
    }

    @Test
    fun `create with invalid code format fails validation_error`() {
        `when`(tenantBaseService.getByUuid("t-1")).thenReturn(tenant("t-1", 200L))

        // 代码必须以字母开头 → 字段语义校验 400
        assertBusinessError(ErrorCodeEnum.VALIDATION_ERROR, "组织代码") {
            service.create(createReq(tenantId = "t-1", parentId = null, code = "1bad"))
        }
    }

    @Test
    fun `create when resolved parent missing by internal id fails organization_not_found`() {
        `when`(tenantBaseService.getByUuid("t-1")).thenReturn(tenant("t-1", 200L))
        // uuid 解析到内部 id 9，但按内部 id 再查已不存在（缓存/回读分叉时服务层守卫兜底）
        `when`(organizationRepository.findOrganizationByUuid("p-1")).thenReturn(org(id = 9, uuid = "p-1"))
        `when`(organizationRepository.findOrganizationById(9L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "父组织不存在: 9") {
            service.create(createReq(tenantId = "t-1", parentId = "p-1", code = "rd-01"))
        }
    }

    @Test
    fun `create beyond max tree depth fails operation_not_allowed`() {
        `when`(tenantBaseService.getByUuid("t-1")).thenReturn(tenant("t-1", 200L))
        // 父节点已在第 10 层 → 新节点为第 11 层，超限
        `when`(organizationRepository.findOrganizationByUuid("p-1")).thenReturn(
            org(id = 9, uuid = "p-1", path = "/9/", level = 10)
        )
        `when`(organizationRepository.findOrganizationById(9L)).thenReturn(
            org(id = 9, uuid = "p-1", path = "/9/", level = 10)
        )

        assertBusinessError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "组织层级深度不能超过10层") {
            service.create(createReq(tenantId = "t-1", parentId = "p-1", code = "rd-01"))
        }
    }

    // ========== update / delete（controller 先解析 uuid，服务层按内部 id 兜底） ==========

    @Test
    fun `update missing organization fails organization_not_found`() {
        `when`(organizationRepository.findOrganizationById(404L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: 404") {
            service.update(404L, updateReq(name = "新名称"))
        }
    }

    @Test
    fun `update with invalid name fails validation_error`() {
        `when`(organizationRepository.findOrganizationById(501L)).thenReturn(
            org(id = 501, code = "rd-01", name = "研发部")
        )

        assertBusinessError(ErrorCodeEnum.VALIDATION_ERROR, "组织名称长度") {
            service.update(501L, updateReq(name = "x"))
        }
    }

    @Test
    fun `update with duplicate code fails resource_already_exists`() {
        `when`(organizationRepository.findOrganizationById(501L)).thenReturn(
            org(id = 501, code = "rd-01", name = "研发部")
        )
        // update 不携带 code 字段：校验器沿用实体现有 code（排除自身后仍冲突 → 唯一性被破坏）
        `when`(organizationRepository.countCodeConflicts(200L, "rd-01", 501L)).thenReturn(1)

        assertBusinessError(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS, "组织代码已存在: rd-01") {
            service.update(501L, updateReq())
        }
    }

    // ========== delete ==========

    @Test
    fun `delete missing organization fails organization_not_found`() {
        `when`(organizationRepository.findOrganizationById(404L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: 404") {
            service.delete(404L)
        }
    }

    @Test
    fun `delete organization with children fails operation_not_allowed`() {
        `when`(organizationRepository.findOrganizationById(501L)).thenReturn(
            org(id = 501, code = "rd-01", name = "研发部")
        )
        `when`(organizationRepository.countChildOrganizations(501L)).thenReturn(1)

        assertBusinessError(
            ErrorCodeEnum.OPERATION_NOT_ALLOWED,
            "组织下有子节点，不能删除（请先删除或移动子节点）"
        ) {
            service.delete(501L)
        }
    }

    // ========== 树操作：moveTo / merge ==========

    @Test
    fun `moveTo onto itself fails validation_error`() {
        `when`(organizationRepository.findOrganizationById(2L)).thenReturn(
            org(id = 2, code = "rd-02", name = "子组织")
        )

        assertBusinessError(ErrorCodeEnum.VALIDATION_ERROR, "不能将组织移动到自己") {
            service.moveTo(parentId = 2L, childId = 2L)
        }
    }

    @Test
    fun `moveTo with missing parent fails organization_not_found`() {
        `when`(organizationRepository.findOrganizationById(99L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "父组织不存在: 99") {
            service.moveTo(parentId = 99L, childId = 2L)
        }
    }

    @Test
    fun `moveTo missing child fails organization_not_found`() {
        `when`(organizationRepository.findOrganizationById(1L)).thenReturn(
            org(id = 1, code = "root", name = "根组织", path = "/1/", level = 0)
        )
        `when`(organizationRepository.findOrganizationById(2L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "子组织不存在: 2") {
            service.moveTo(parentId = 1L, childId = 2L)
        }
    }

    @Test
    fun `moveTo under own descendant fails operation_not_allowed`() {
        // 把节点 1（/1/）移动到它的子孙节点 2（/1/2/）之下 → 成环
        `when`(organizationRepository.findOrganizationById(1L)).thenReturn(
            org(id = 1, code = "root", name = "根组织", path = "/1/", level = 0)
        )
        `when`(organizationRepository.findOrganizationById(2L)).thenReturn(
            org(id = 2, parentId = 1L, code = "rd-02", name = "子组织", path = "/1/2/", level = 1)
        )

        assertBusinessError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "不能移动到自己的子孙节点") {
            service.moveTo(parentId = 2L, childId = 1L)
        }
    }

    @Test
    fun `merge missing target fails organization_not_found`() {
        `when`(organizationRepository.findOrganizationById(1L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "目标组织不存在: 1") {
            service.merge(targetId = 1L, sourceId = 2L)
        }
    }

    @Test
    fun `merge missing source fails organization_not_found`() {
        `when`(organizationRepository.findOrganizationById(1L)).thenReturn(
            org(id = 1, code = "root", name = "根组织")
        )
        `when`(organizationRepository.findOrganizationById(2L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "源组织不存在: 2") {
            service.merge(targetId = 1L, sourceId = 2L)
        }
    }

    @Test
    fun `merge across tenants fails tenant_mismatch`() {
        `when`(organizationRepository.findOrganizationById(1L)).thenReturn(
            org(id = 1, tenantId = 100L, code = "root", name = "根组织")
        )
        `when`(organizationRepository.findOrganizationById(2L)).thenReturn(
            org(id = 2, tenantId = 200L, code = "other", name = "别租户组织")
        )

        assertBusinessError(ErrorCodeEnum.TENANT_MISMATCH, "不能跨租户合并组织") {
            service.merge(targetId = 1L, sourceId = 2L)
        }
    }

    // ========== 查询类兜底（split/descendants/ancestors/quota/dataScope） ==========

    @Test
    fun `split missing organization fails organization_not_found`() {
        `when`(organizationRepository.findOrganizationById(404L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: 404") {
            service.split(404L, listOf("新组织一", "新组织二"))
        }
    }

    @Test
    fun `getDescendants missing organization fails organization_not_found`() {
        `when`(organizationRepository.findOrganizationById(404L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: 404") {
            service.getDescendants(404L)
        }
    }

    @Test
    fun `getAncestors missing organization fails organization_not_found`() {
        `when`(organizationRepository.findOrganizationById(404L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: 404") {
            service.getAncestors(404L)
        }
    }

    @Test
    fun `getQuotaUsage missing organization fails organization_not_found`() {
        `when`(organizationRepository.findOrganizationById(404L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: 404") {
            service.getQuotaUsage(404L)
        }
    }

    @Test
    fun `getDataScope missing organization fails organization_not_found`() {
        `when`(organizationRepository.findOrganizationById(404L)).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: 404") {
            service.getDataScope(404L)
        }
    }

    // ========== 未实现能力（R18 统一错误出口：Error → problem+json not_implemented，501） ==========

    @Test
    fun `moveBefore is not implemented and exits as not_implemented problem`() {
        val exception = assertThrows(ProblemException::class.java) {
            service.moveBefore(targetId = 1L, sourceId = 2L)
        }
        assertEquals("not_implemented", exception.code)
    }

    @Test
    fun `moveAfter is not implemented and exits as not_implemented problem`() {
        val exception = assertThrows(ProblemException::class.java) {
            service.moveAfter(targetId = 1L, sourceId = 2L)
        }
        assertEquals("not_implemented", exception.code)
    }

    @Test
    fun `getInheritedPermissions is not implemented and exits as not_implemented problem`() {
        val exception = assertThrows(ProblemException::class.java) {
            service.getInheritedPermissions(1L)
        }
        assertEquals("not_implemented", exception.code)
    }
}
