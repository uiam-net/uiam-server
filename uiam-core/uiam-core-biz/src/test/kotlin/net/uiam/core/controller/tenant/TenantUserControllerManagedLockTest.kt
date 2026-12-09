package net.uiam.core.controller.tenant

import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.http.MediaType
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.IOneTimePasswordService
import net.uiam.core.bridge.ISourceManagedGuard
import net.uiam.core.bridge.SourceManagedGuard
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.exception.UiamProblemCodes
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.attribute.IMembershipAttributeValuesService
import net.uiam.core.service.attribute.MemberTagSuggestionService
import net.uiam.core.service.authz.IUserRoleQueryService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.identity.impl.UserBatchImportService
import net.uiam.core.service.impl.OffboardingChecklistService
import net.uiam.core.search.MembershipAttributeRsqlSpecs
import tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice
import tools.jackson.databind.json.JsonMapper
import kotlin.test.AfterTest
import kotlin.test.assertEquals

/**
 * 租户用户写端点的源端托管只读锁契约测试（legacy ERP sidecar bridge Task 3）。
 *
 * `PUT /admv1/users/{uuid}` 与 `POST /admv1/users/{uuid}/clear-phone` 在成员被身份源托管时
 * 必须返回 409 problem+json（code `source_managed_readonly`），且不落库——
 * 锁在成员关系解析之后、任何写操作之前。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class TenantUserControllerManagedLockTest {

    private val membershipRepository = mock(MembershipRepository::class.java)
    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val guard: ISourceManagedGuard = SourceManagedGuard(bindingRepository)
    private val mapper = JsonMapper.builder().build()

    private val controller = TenantUserController(
        membershipRepository = membershipRepository,
        membershipBaseService = mock(IMembershipBaseService::class.java),
        membershipInternalService = mock(IMembershipInternalService::class.java),
        userBatchImportService = mock(UserBatchImportService::class.java),
        tenantRepository = mock(TenantRepository::class.java),
        spaceRepository = mock(SpaceRepository::class.java),
        credentialBaseService = mock(ICredentialBaseService::class.java),
        oneTimePasswordService = mock(IOneTimePasswordService::class.java),
        userRoleQueryService = mock(IUserRoleQueryService::class.java),
        fieldValuesService = mock(IMembershipAttributeValuesService::class.java),
        memberTagSuggestionService = mock(MemberTagSuggestionService::class.java),
        offboardingChecklistService = mock(OffboardingChecklistService::class.java),
        membershipAttributeRsqlSpecs = mock(MembershipAttributeRsqlSpecs::class.java),
        sourceManagedGuard = guard,
    )

    private val mockMvc = MockMvcBuilders.standaloneSetup(controller)
        .setControllerAdvice(UniExceptionControllerAdvice())
        .build()

    init {
        // standalone MockMvc 无容器装配：ProblemRegistry 显式全量注册（幂等）
        UiamProblemCodes.registerAll()
    }

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
    }

    private fun stubManagedMember(uuid: String) {
        `when`(membershipRepository.findMembershipByUuid(uuid)).thenReturn(
            MembershipEntity(
                id = 10L,
                uuid = uuid,
                tenantId = 200L,
                username = "alice",
                status = MembershipEntity.STATUS_ACTIVE,
            )
        )
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.USER, listOf(10L)))
            .thenReturn(setOf(10L))
    }

    @Test
    fun `PUT admv1 users uuid on a managed member returns 409 problem json with code source_managed_readonly`() {
        stubManagedMember("m-1")

        RequestContext.setTenant(200L, "acme")
        val result = try {
            mockMvc.perform(
                put("/admv1/users/{id}", "m-1")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("""{"display_name":"x"}""")
            ).andReturn()
        } finally {
            RequestContext.clear()
        }

        val response = result.response
        assertEquals(409, response.status)
        assertEquals("application/problem+json", response.contentType)
        val body = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("source_managed_readonly", body["code"])
    }

    @Test
    fun `POST admv1 users uuid clear-phone on a managed member returns 409 problem json with code source_managed_readonly`() {
        stubManagedMember("m-2")

        RequestContext.setTenant(200L, "acme")
        val result = try {
            mockMvc.perform(post("/admv1/users/{id}/clear-phone", "m-2")).andReturn()
        } finally {
            RequestContext.clear()
        }

        val response = result.response
        assertEquals(409, response.status)
        assertEquals("application/problem+json", response.contentType)
        val body = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("source_managed_readonly", body["code"])
    }
}
