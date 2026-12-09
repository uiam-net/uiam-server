package net.uiam.dept.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.core.context.RequestContext
import net.uiam.core.exception.UiamProblemCodes
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.dept.service.IOrganizationService
import tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper

/**
 * 组织接口的租户守卫（R20）。
 *
 * Resp 的 `tenantId` 是 uuid（uuid-only 契约），而上下文里的租户是数字内部 id——控制器此前拿
 * 两者直接比对，永远不等：租户管理员访问**本租户**的组织，凡是按 id 取组织的接口一律
 * 403 `tenant_mismatch`（详情 / 更新 / 删除 / 子节点 / 移动 / 合并 / 成员 / 配额）。
 *
 * 现契约：按内部租户 id 比对；跨租户访问与「查不到」同码同形（404 `organization_not_found`，
 * 中性文案，细节只进日志），不可区分。
 */
class OrganizationControllerTenantAccessTest {

    private val organizationService = mock(IOrganizationService::class.java)
    private val roleCheckService = mock(IRoleCheckService::class.java)

    private val mapper = JsonMapper.builder().build()

    private val mockMvc = MockMvcBuilders.standaloneSetup(
        OrganizationController(
            organizationService,
            roleCheckService,
            mock(ITenantBaseService::class.java),
            mock(IMembershipBaseService::class.java)
        )
    ).setControllerAdvice(UniExceptionControllerAdvice()).build()

    /** Resp 对外的租户标识是 uuid；内部 id 只在 JsonIgnore 字段上 */
    private val tenantUuid = "01972e5b-c90d-7f51-9fc6-666666666666"
    private val ownTenantId = 7L
    private val otherTenantId = 8L

    init {
        UiamProblemCodes.registerAll()
        `when`(roleCheckService.isSystemAdmin()).thenReturn(false)
    }

    @BeforeEach
    fun setCurrentTenant() {
        RequestContext.setTenant(ownTenantId, "tenant-a")
    }

    @AfterEach
    fun clearContext() {
        RequestContext.clear()
    }

    private fun org(id: Long, uuid: String, tenantId: Long) = OrganizationResp(
        id = uuid,
        internalId = id,
        tenantId = tenantUuid,
        internalTenantId = tenantId,
        parentId = null,
        type = OrganizationTypeEnum.DEPARTMENT,
        code = "org-$id",
        name = "组织$id",
        description = null,
        leaderId = null,
        parentPath = null,
        treePath = null,
        path = null,
        level = 0,
        sortOrder = 0,
        status = 1,
        quotaMaxUsers = 0,
        quotaMaxDepts = 0,
        createdAt = null,
        updatedAt = null
    )

    private fun stubOwnOrganization() {
        `when`(organizationService.getByUuid("org-own")).thenReturn(org(9L, "org-own", ownTenantId))
        `when`(organizationService.getById(9L)).thenReturn(org(9L, "org-own", ownTenantId))
    }

    @Test
    fun `tenant admin reads an organization of the own tenant`() {
        stubOwnOrganization()

        val response = mockMvc.perform(get("/admv1/organizations/org-own")).andReturn().response

        assertEquals(200, response.status, "本租户组织应可读，实际 body=${response.contentAsString}")
    }

    @Test
    fun `tenant admin deletes an organization of the own tenant`() {
        stubOwnOrganization()
        `when`(organizationService.delete(9L)).thenReturn(true)

        val response = mockMvc.perform(
            org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete("/admv1/organizations/org-own")
        ).andReturn().response

        assertEquals(200, response.status, "本租户组织应可删，实际 body=${response.contentAsString}")
    }

    @Test
    fun `tenant admin moves an organization before another one of the own tenant`() {
        stubOwnOrganization()
        `when`(organizationService.getByUuid("org-target")).thenReturn(org(4L, "org-target", ownTenantId))
        `when`(organizationService.getById(4L)).thenReturn(org(4L, "org-target", ownTenantId))
        `when`(organizationService.moveBefore(4L, 9L)).thenReturn(true)

        val response = mockMvc.perform(post("/admv1/organizations/org-own/move-before").param("targetId", "org-target"))
            .andReturn().response

        assertEquals(200, response.status, "本租户内移动应放行到服务层，实际 body=${response.contentAsString}")
    }

    @Test
    fun `organization of another tenant is not found and is indistinguishable from a missing one`() {
        `when`(organizationService.getByUuid("org-foreign")).thenReturn(org(8L, "org-foreign", otherTenantId))

        val foreign = mockMvc.perform(get("/admv1/organizations/org-foreign")).andReturn().response
        val missing = mockMvc.perform(get("/admv1/organizations/no-such-org")).andReturn().response

        assertEquals(404, foreign.status, "他租户组织应 404，实际 body=${foreign.contentAsString}")
        val foreignBody: JsonNode = mapper.readTree(foreign.contentAsString)
        assertEquals("organization_not_found", foreignBody["code"].asString())
        assertEquals("组织不存在", foreignBody["detail"].asString())
        // 与不存在同码同形
        assertEquals(missing.status, foreign.status)
        assertEquals(mapper.readTree(missing.contentAsString)["code"].asString(), foreignBody["code"].asString())
        assertEquals(mapper.readTree(missing.contentAsString)["detail"].asString(), foreignBody["detail"].asString())
    }

    @Test
    fun `move-before is rejected when only the target belongs to another tenant`() {
        stubOwnOrganization()
        `when`(organizationService.getByUuid("org-foreign-target")).thenReturn(org(5L, "org-foreign-target", otherTenantId))
        `when`(organizationService.getById(5L)).thenReturn(org(5L, "org-foreign-target", otherTenantId))

        val response = mockMvc.perform(
            post("/admv1/organizations/org-own/move-before").param("targetId", "org-foreign-target")
        ).andReturn().response

        assertEquals(404, response.status, "目标在他租户应 404，实际 body=${response.contentAsString}")
        val body: JsonNode = mapper.readTree(response.contentAsString)
        assertEquals("organization_not_found", body["code"].asString())
        assertTrue(!response.contentAsString.contains(tenantUuid), "不得回显他租户标识: ${response.contentAsString}")
        verify(organizationService, never()).moveBefore(5L, 9L)
    }
}
