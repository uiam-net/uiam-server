package net.uiam.dept.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.core.exception.UiamProblemCodes
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.dept.service.IOrganizationService
import tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice
import tools.jackson.databind.json.JsonMapper

/**
 * MVC 级代表用例：未实现的组织能力经统一出口必须是 problem+json `not_implemented`（501），
 * 不能再以 `NotImplementedError`（Error）穿透到容器错误页。
 * 以 move-before 端点为代表（move-after 同理，服务层单测见 OrganizationServiceErrorContractTest）。
 */
class OrganizationControllerMoveNotImplementedTest {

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

    init {
        UiamProblemCodes.registerAll()
        `when`(roleCheckService.isSystemAdmin()).thenReturn(true)
        `when`(organizationService.getByUuid("org-src")).thenReturn(org(id = 9L, uuid = "org-src"))
        `when`(organizationService.getById(9L)).thenReturn(org(id = 9L, uuid = "org-src"))
        `when`(organizationService.getByUuid("org-target")).thenReturn(org(id = 8L, uuid = "org-target"))
        `when`(organizationService.getById(8L)).thenReturn(org(id = 8L, uuid = "org-target"))
        // 服务层未实现行为由 mock 显式抛出（真实实现见 OrganizationServiceImpl.moveBefore）
        `when`(organizationService.moveBefore(8L, 9L))
            .thenThrow(tech.zhenbei.unilibs.rest.problem.ProblemException("not_implemented", "moveBefore 尚未实现"))
    }

    private fun org(id: Long, uuid: String) = OrganizationResp(
        id = uuid,
        internalId = id,
        tenantId = "01972e5b-c90d-7f51-9fc6-666666666666",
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

    @Test
    fun `move-before surfaces as 501 not_implemented problem json`() {
        val response = mockMvc.perform(
            post("/admv1/organizations/org-src/move-before").param("targetId", "org-target")
        ).andReturn().response

        assertEquals(501, response.status)
        assertEquals("application/problem+json", response.contentType)
        val body = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("not_implemented", body["code"])
    }
}
