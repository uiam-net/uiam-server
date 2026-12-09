package net.uiam.core.service.impl

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.springframework.beans.factory.ObjectProvider
import net.uiam.authn.domain.dto.ApiKeyItemResp
import net.uiam.authn.service.IPersonalApiKeyService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmChatResponse
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.core.domain.resp.RoleBriefResp
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.authz.IUserRoleQueryService
import net.uiam.core.service.connector.IUserIdentityBindingQueryPort
import net.uiam.core.service.connector.UserIdentityBindingBrief
import net.uiam.dept.service.IOrganizationService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * 离职交接检查单服务单测（纯 Mockito，不连库、不打真实 LLM）。
 *
 * 覆盖：AI 开关门禁、租户归属校验、四 section 装配（角色/keys/负责部门/绑定）、
 * 负责部门按 leaderId 过滤、绑定端口不可用降级、失败重试一次、prompt 事实。
 */
class OffboardingChecklistServiceTest {

    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val userRoleQueryService: IUserRoleQueryService = mock(IUserRoleQueryService::class.java)
    private val personalApiKeyService: IPersonalApiKeyService = mock(IPersonalApiKeyService::class.java)
    private val organizationService: IOrganizationService = mock(IOrganizationService::class.java)
    private val bindingPort: IUserIdentityBindingQueryPort = mock(IUserIdentityBindingQueryPort::class.java)
    private val bindingPortProvider: ObjectProvider<IUserIdentityBindingQueryPort> =
        mock(ObjectProvider::class.java) as ObjectProvider<IUserIdentityBindingQueryPort>
    private val llmChatClient: LlmChatClient = mock(LlmChatClient::class.java)

    private val props = LlmProperties(enabled = true, apiKey = "test-key")

    private fun service(bindingsEnabled: Boolean = true) = OffboardingChecklistService(
        membershipRepository = membershipRepository,
        userRoleQueryService = userRoleQueryService,
        personalApiKeyService = personalApiKeyService,
        organizationService = organizationService,
        bindingQueryPort = bindingPortProvider,
        llmChatClient = llmChatClient,
        llmProperties = props
    ).let {
        `when`(bindingPortProvider.ifAvailable).thenReturn(if (bindingsEnabled) bindingPort else null)
        it
    }

    private val validLlmJson =
        """{"summary":"张三负责客户成功部且名下有 1 个活跃 API key，移交需优先处理。","risk_items":["客户成功部需指定新负责人"]}"""

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(100L)
        RequestContext.setSpaceId(200L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    // Mockito 5 any()/capture() 对引用类型返回 null —— 非空参数位置 elvis 占位
    private fun anyRequest(): LlmChatRequest = Mockito.any() ?: LlmChatRequest(system = "", user = "")

    /** 成员 42 归属 identity 700——社交绑定按 identity id 存取，与 membership id 是两套主键 */
    private fun stubMembership(identityId: Long? = 700L) {
        `when`(membershipRepository.findMembershipByUuid("m-uuid")).thenReturn(
            MembershipEntity(
                id = 42L, uuid = "m-uuid", tenantId = 100L, username = "zhangsan", displayName = "张三",
                identityId = identityId,
            )
        )
    }

    private fun org(name: String?, path: String?, leaderUuid: String?) = OrganizationResp(
        id = "org-uuid-$name",
        tenantId = null,
        parentId = null,
        type = null,
        code = "org-$name",
        name = name,
        description = null,
        leaderId = leaderUuid,
        parentPath = null,
        treePath = null,
        path = path,
        level = null,
        sortOrder = null,
        status = null,
        quotaMaxUsers = null,
        quotaMaxDepts = null,
        createdAt = null,
        updatedAt = null
    )

    @Test
    fun `assembles all sections with deterministic facts and llm narrative`() {
        stubMembership()
        `when`(userRoleQueryService.getUserRoles(42L)).thenReturn(
            listOf(RoleBriefResp(id = "r-uuid", internalId = 7L, code = "tenant_admin", name = "租户管理员"))
        )
        `when`(personalApiKeyService.listApiKeys(42L, 100L)).thenReturn(
            listOf(
                ApiKeyItemResp(
                    id = "k-uuid",
                    name = "数据同步 key",
                    prefix = "uak_",
                    preview = "",
                    status = 1,
                    roleScope = "tenant",
                    roleIds = null,
                    lastUsedAt = null,
                    expiresAt = null,
                    createdAt = OffsetDateTime.now()
                )
            )
        )
        `when`(organizationService.getOrganizationsByMembership(42L, 200L)).thenReturn(
            listOf(
                org("客户成功部", "/总公司/客户成功部", leaderUuid = "m-uuid"),
                org("研发部", "/总公司/研发部", leaderUuid = "other-uuid")
            )
        )
        `when`(bindingPort.listBindings(700L)).thenReturn(
            listOf(UserIdentityBindingBrief(connectorType = "wechat", accountLabel = "o12x***"))
        )
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))

        val resp = service().generate("m-uuid")

        assertEquals("m-uuid", resp.userId)
        assertEquals("zhangsan", resp.username)
        assertEquals("张三", resp.displayName)
        assertEquals(1, resp.roles.size)
        assertEquals("tenant_admin", resp.roles[0].code)
        assertEquals(1, resp.apiKeys.size)
        assertEquals("uak_", resp.apiKeys[0].prefix)
        // leaderId 过滤：只留本人负责的部门
        assertEquals(1, resp.ledDepartments.size)
        assertEquals("客户成功部", resp.ledDepartments[0].name)
        assertEquals(1, resp.identityBindings.size)
        assertEquals("o12x***", resp.identityBindings[0].accountLabel)
        assertTrue(resp.bindingsAvailable)
        assertTrue(resp.summary.contains("客户成功部"))
        assertEquals(1, resp.riskItems.size)
        assertEquals(OffboardingChecklistService.STATUS_GENERATED, resp.status)
        assertTrue(resp.disclaimer.contains("AI"))
    }

    @Test
    fun `bindings section degrades when port unavailable`() {
        stubMembership()
        `when`(userRoleQueryService.getUserRoles(42L)).thenReturn(emptyList())
        `when`(personalApiKeyService.listApiKeys(42L, 100L)).thenReturn(emptyList())
        `when`(organizationService.getOrganizationsByMembership(42L, 200L)).thenReturn(emptyList())
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))

        val resp = service(bindingsEnabled = false).generate("m-uuid")

        assertFalse(resp.bindingsAvailable)
        assertTrue(resp.identityBindings.isEmpty())
        verifyNoInteractions(bindingPort)
    }

    @Test
    fun `bindings section is skipped when membership has no identity`() {
        stubMembership(identityId = null)
        `when`(userRoleQueryService.getUserRoles(42L)).thenReturn(emptyList())
        `when`(personalApiKeyService.listApiKeys(42L, 100L)).thenReturn(emptyList())
        `when`(organizationService.getOrganizationsByMembership(42L, 200L)).thenReturn(emptyList())
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))

        val resp = service(bindingsEnabled = true).generate("m-uuid")

        assertTrue(resp.identityBindings.isEmpty())
        verifyNoInteractions(bindingPort)
    }

    @Test
    fun `disabled llm throws ai not configured without calling anything`() {
        val disabled = OffboardingChecklistService(
            membershipRepository = membershipRepository,
            userRoleQueryService = userRoleQueryService,
            personalApiKeyService = personalApiKeyService,
            organizationService = organizationService,
            bindingQueryPort = bindingPortProvider,
            llmChatClient = llmChatClient,
            llmProperties = LlmProperties(enabled = false, apiKey = "test-key")
        )

        val ex = assertThrows(ProblemException::class.java) { disabled.generate("m-uuid") }

        assertTrue(ex.message?.contains("AI 生成未启用") == true)
        verifyNoInteractions(llmChatClient)
        verifyNoInteractions(membershipRepository)
    }

    @Test
    fun `membership must exist within tenant`() {
        `when`(membershipRepository.findMembershipByUuid("m-uuid")).thenReturn(null)

        assertThrows(ProblemException::class.java) { service().generate("m-uuid") }

        verify(llmChatClient, times(0)).complete(anyRequest())
    }

    @Test
    fun `prompt carries checklist facts and evidence rules`() {
        stubMembership()
        `when`(userRoleQueryService.getUserRoles(42L)).thenReturn(emptyList())
        `when`(personalApiKeyService.listApiKeys(42L, 100L)).thenReturn(emptyList())
        `when`(organizationService.getOrganizationsByMembership(42L, 200L)).thenReturn(emptyList())
        `when`(bindingPort.listBindings(700L)).thenReturn(emptyList())
        val captor = ArgumentCaptor.forClass(LlmChatRequest::class.java)
        `when`(llmChatClient.complete(captor.capture() ?: LlmChatRequest(system = "", user = "")))
            .thenReturn(LlmChatResponse(validLlmJson))

        service().generate("m-uuid")

        val request = captor.value
        assertTrue(request.user.contains("张三"))
        assertTrue(request.system.contains("只引用给定清单"))
    }

    @Test
    fun `retries once then gives up`() {
        stubMembership()
        `when`(userRoleQueryService.getUserRoles(42L)).thenReturn(emptyList())
        `when`(personalApiKeyService.listApiKeys(42L, 100L)).thenReturn(emptyList())
        `when`(organizationService.getOrganizationsByMembership(42L, 200L)).thenReturn(emptyList())
        `when`(bindingPort.listBindings(700L)).thenReturn(emptyList())
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenThrow(RuntimeException("上游仍超时"))

        val ex = assertThrows(ProblemException::class.java) { service().generate("m-uuid") }

        assertTrue(ex.message?.contains("离职交接检查单生成失败") == true)
        verify(llmChatClient, times(2)).complete(anyRequest())
    }

    @Test
    fun `retries once then succeeds`() {
        stubMembership()
        `when`(userRoleQueryService.getUserRoles(42L)).thenReturn(emptyList())
        `when`(personalApiKeyService.listApiKeys(42L, 100L)).thenReturn(emptyList())
        `when`(organizationService.getOrganizationsByMembership(42L, 200L)).thenReturn(emptyList())
        `when`(bindingPort.listBindings(700L)).thenReturn(emptyList())
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenReturn(LlmChatResponse(validLlmJson))

        val resp = service().generate("m-uuid")

        assertEquals(OffboardingChecklistService.STATUS_GENERATED, resp.status)
        verify(llmChatClient, times(2)).complete(anyRequest())
    }
}
