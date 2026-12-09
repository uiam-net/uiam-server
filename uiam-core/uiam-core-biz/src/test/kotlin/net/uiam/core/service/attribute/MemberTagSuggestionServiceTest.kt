package net.uiam.core.service.attribute

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmChatResponse
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.dept.service.IOrganizationService
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import net.uiam.metadata.attribute.repository.AttributeRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 员工标签 AI 建议服务单测（纯 Mockito，不连库、不打真实 LLM）。
 *
 * 覆盖：AI 开关门禁、租户/空间校验、无标签体系短路（不调 LLM）、
 * prompt 装配（资料/组织/当前标签/选项）、label→uuid 白名单映射、
 * 失败重试一次后放弃。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
class MemberTagSuggestionServiceTest {

    private val membershipRepo: MembershipRepository = mock(MembershipRepository::class.java)
    private val attributeRepo: AttributeRepository = mock(AttributeRepository::class.java)
    private val organizationService: IOrganizationService = mock(IOrganizationService::class.java)
    private val llmChatClient: LlmChatClient = mock(LlmChatClient::class.java)

    private val props = LlmProperties(enabled = true, apiKey = "test-key")
    private val service = MemberTagSuggestionService(
        membershipRepository = membershipRepo,
        attributeRepository = attributeRepo,
        organizationService = organizationService,
        llmChatClient = llmChatClient,
        llmProperties = props
    )

    private val membership = MembershipEntity(
        id = 11L,
        uuid = "member-uuid",
        tenantId = 100L,
        spaceId = 2L,
        username = "zhangsan",
        displayName = "张三"
    )

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(100L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    // Mockito 的 any() 对 Kotlin 非空参数返回 null —— elvis 占位（同 MembershipAttributeValuesServiceImplTest 裁定）。
    private fun anyRequest(): LlmChatRequest = any() ?: LlmChatRequest(system = "", user = "")
    private fun anyId(): Long = any() ?: 0L

    private fun stubTaxonomy() {
        val field = AttributeEntity(
            id = 21L,
            uuid = "field-uuid-1",
            fieldKey = "tech_dir",
            displayName = "技术方向",
            category = "label",
            valueType = "multiselect"
        )
        val options = listOf(
            AttributeOptionEntity(id = 31L, uuid = "uuid-a", fieldId = 21L, optionLabel = "后端", optionValue = "backend"),
            AttributeOptionEntity(id = 32L, uuid = "uuid-b", fieldId = 21L, optionLabel = "前端", optionValue = "frontend")
        )
        `when`(attributeRepo.listBySpace(100L, 2L, "label")).thenReturn(listOf(field))
        `when`(attributeRepo.listOptionsByFieldIds(listOf(21L))).thenReturn(mapOf(21L to options))
    }

    private fun stubMembership() {
        `when`(membershipRepo.findMembershipByUuid("member-uuid")).thenReturn(membership)
        `when`(membershipRepo.listExtensionsByIds(listOf(11L)))
            .thenReturn(mapOf(11L to """{"f_21":["backend"]}"""))
        `when`(organizationService.getOrganizationsByMembership(11L, 2L)).thenReturn(emptyList())
    }

    @Test
    fun `disabled llm throws ai not configured without calling llm`() {
        val disabled = MemberTagSuggestionService(
            membershipRepository = membershipRepo,
            attributeRepository = attributeRepo,
            organizationService = organizationService,
            llmChatClient = llmChatClient,
            llmProperties = LlmProperties(enabled = false, apiKey = "test-key")
        )

        val ex = assertThrows(ProblemException::class.java) { disabled.suggest("member-uuid") }

        assertTrue(ex.message?.contains("AI 生成未启用") == true)
        verify(llmChatClient, never()).complete(anyRequest())
    }

    @Test
    fun `blank api key throws ai not configured`() {
        val noKey = MemberTagSuggestionService(
            membershipRepository = membershipRepo,
            attributeRepository = attributeRepo,
            organizationService = organizationService,
            llmChatClient = llmChatClient,
            llmProperties = LlmProperties(enabled = true, apiKey = "")
        )

        assertThrows(ProblemException::class.java) { noKey.suggest("member-uuid") }
        verify(llmChatClient, never()).complete(anyRequest())
    }

    @Test
    fun `unknown member throws membership not found`() {
        `when`(membershipRepo.findMembershipByUuid("missing")).thenReturn(null)

        assertThrows(ProblemException::class.java) { service.suggest("missing") }
        verify(llmChatClient, never()).complete(anyRequest())
    }

    @Test
    fun `cross tenant member throws access denied`() {
        val foreign = membership.copy(tenantId = 999L)
        `when`(membershipRepo.findMembershipByUuid("member-uuid")).thenReturn(foreign)

        assertThrows(ProblemException::class.java) { service.suggest("member-uuid") }
        verify(llmChatClient, never()).complete(anyRequest())
    }

    @Test
    fun `member without space throws invalid parameter`() {
        `when`(membershipRepo.findMembershipByUuid("member-uuid")).thenReturn(membership.copy(spaceId = null))

        assertThrows(ProblemException::class.java) { service.suggest("member-uuid") }
        verify(llmChatClient, never()).complete(anyRequest())
    }

    @Test
    fun `no label taxonomy short-circuits with empty tags and no llm call`() {
        `when`(membershipRepo.findMembershipByUuid("member-uuid")).thenReturn(membership)
        `when`(attributeRepo.listBySpace(100L, 2L, "label")).thenReturn(emptyList())
        `when`(attributeRepo.listOptionsByFieldIds(emptyList())).thenReturn(emptyMap())

        val resp = service.suggest("member-uuid")

        assertEquals("member-uuid", resp.memberId)
        assertEquals("张三", resp.memberName)
        assertTrue(resp.tags.isEmpty())
        verify(llmChatClient, never()).complete(anyRequest())
        verify(organizationService, never()).getOrganizationsByMembership(anyId(), anyId())
    }

    @Test
    fun `happy path maps labels to option uuids`() {
        stubMembership()
        stubTaxonomy()
        `when`(llmChatClient.complete(anyRequest()))
            .thenReturn(LlmChatResponse("""{"tags":[{"field_id":"field-uuid-1","values":["后端"]}]}"""))

        val resp = service.suggest("member-uuid")

        assertEquals("member-uuid", resp.memberId)
        assertEquals("张三", resp.memberName)
        assertEquals(1, resp.tags.size)
        val tag = resp.tags.single()
        assertEquals("field-uuid-1", tag.fieldId)
        assertEquals("技术方向", tag.fieldName)
        assertEquals(1, tag.options.size)
        assertEquals("uuid-a", tag.options.single().uuid)
        assertEquals("后端", tag.options.single().label)
    }

    @Test
    fun `prompt carries profile org path current tags and option labels`() {
        stubMembership()
        stubTaxonomy()
        val captor = ArgumentCaptor.forClass(LlmChatRequest::class.java)
        `when`(llmChatClient.complete(captor.capture() ?: LlmChatRequest(system = "", user = "")))
            .thenReturn(LlmChatResponse("""{"tags":[{"field_id":"field-uuid-1","values":["后端"]}]}"""))

        service.suggest("member-uuid")

        val prompt = captor.value.user
        assertTrue(prompt.contains("zhangsan"))
        assertTrue(prompt.contains("张三"))
        assertTrue(prompt.contains("field-uuid-1"))
        assertTrue(prompt.contains("前端"))
        assertTrue(prompt.contains("backend"))
        assertTrue(captor.value.system.contains("JSON"))
    }

    @Test
    fun `malformed llm output retried once then fails with ai generation failed`() {
        stubMembership()
        stubTaxonomy()
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse("不是 JSON"))

        assertThrows(ProblemException::class.java) { service.suggest("member-uuid") }
        verify(llmChatClient, times(2)).complete(anyRequest())
    }

    @Test
    fun `first llm failure retried and succeeded`() {
        stubMembership()
        stubTaxonomy()
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("transient"))
            .thenReturn(LlmChatResponse("""{"tags":[{"field_id":"field-uuid-1","values":["前端"]}]}"""))

        val resp = service.suggest("member-uuid")

        assertEquals("uuid-b", resp.tags.single().options.single().uuid)
        verify(llmChatClient, times(2)).complete(anyRequest())
    }

    @Test
    fun `suggestion limited to whitelist labels only`() {
        stubMembership()
        stubTaxonomy()
        `when`(llmChatClient.complete(anyRequest()))
            .thenReturn(
                LlmChatResponse(
                    """{"tags":[{"field_id":"field-uuid-1","values":["后端","发明的新标签"]},
                        {"field_id":"field-x","values":["后端"]}]}"""
                )
            )

        val resp = service.suggest("member-uuid")

        assertEquals(1, resp.tags.size)
        assertEquals(listOf("uuid-a"), resp.tags.single().options.map { it.uuid })
    }
}
