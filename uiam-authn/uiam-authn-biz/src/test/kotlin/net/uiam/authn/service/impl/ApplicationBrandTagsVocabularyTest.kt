package net.uiam.authn.service.impl

import org.jooq.Condition
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.entity.ApplicationTypeVocabulary
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationUpdateReq
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IOAuth2TokenService
import net.uiam.authn.service.ISubjectTokenRevocationService
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.db.tables.AuthnApplications

/**
 * 应用品牌字段/标签/类型词表契约（integration-scenarios 028）：
 * logo_url 等品牌列此前"请求可传、服务端丢弃"（console 表单存不下）；
 * tags 是运营分组的最小实现（JSON 数组列 + 可移植 LIKE 过滤）；
 * appType 对外语表（WEB/SPA/NATIVE/SERVICE）与 DB 内部值双向一致。
 */
class ApplicationBrandTagsVocabularyTest {

    private val applicationStore = mock(ApplicationRepository::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val oAuth2TokenService = mock(IOAuth2TokenService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)
    private val revocationService = mock(ISubjectTokenRevocationService::class.java)

    private lateinit var service: ApplicationAdminServiceImpl

    @BeforeEach
    fun setUp() {
        service = ApplicationAdminServiceImpl(
            applicationStore = applicationStore,
            eventPublisher = eventPublisher,
            oAuth2TokenService = oAuth2TokenService,
            membershipRepository = membershipRepository,
            tenantService = tenantService,
            passwordEncoder = BCryptPasswordEncoder(4),
            subjectTokenRevocationService = revocationService
        )
        `when`(applicationStore.insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)
        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)
    }

    private fun createReq() = ApplicationCreateReq(
        code = "demoapp",
        name = "示例应用",
        description = "AI 平台",
        appType = "SERVICE",
        redirectUris = listOf(),
        grantTypes = listOf("client_credentials"),
        scopes = listOf("api:read"),
        tokenEndpointAuthMethod = "client_secret_basic",
        logoUrl = "https://example.com/logo.png",
        homeUrl = "https://example.com",
        privacyUrl = "https://example.com/privacy",
        termsUrl = "https://example.com/terms",
        tags = listOf("ai-integration", "internal-system")
    )

    @Test
    fun `create persists brand fields and tags`() {
        service.createApplication("10", createReq())

        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        val saved = captor.value!!
        assertEquals("https://example.com/logo.png", saved.logoUrl)
        assertEquals("https://example.com", saved.homeUrl)
        assertEquals("https://example.com/privacy", saved.privacyUrl)
        assertEquals("https://example.com/terms", saved.termsUrl)
        assertTrue(saved.tags!!.contains("ai-integration"), saved.tags)
        assertTrue(saved.tags!!.contains("internal-system"), saved.tags)
    }

    @Test
    fun `resp echoes brand and tags with external app type`() {
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(
            ApplicationEntity(
                id = 42L, uuid = "app-uuid", tenantId = 10L,
                clientId = "demoapp", name = "示例应用",
                type = "MachineToMachine",
                logoUrl = "https://example.com/logo.png",
                homeUrl = "https://example.com",
                tags = "[\"ai-integration\"]"
            )
        )

        val resp = service.updateApplication(
            "app-uuid",
            ApplicationUpdateReq(
                name = "示例应用",
                description = null,
                appType = null,
                redirectUris = listOf(),
                grantTypes = listOf(),
                scopes = listOf(),
                tokenEndpointAuthMethod = null,
                isDefaultLogin = null,
                logoUrl = "https://cdn.example.com/new-logo.png",
                homeUrl = null,
                privacyUrl = null,
                termsUrl = null
            )
        )!!

        assertEquals("SERVICE", resp.appType, "对外词表（内部 MachineToMachine → SERVICE）")
        assertEquals("https://cdn.example.com/new-logo.png", resp.logoUrl)
        assertEquals("https://example.com", resp.homeUrl)
        assertEquals(listOf("ai-integration"), resp.tags)
    }

    @Test
    fun `update with null tags keeps existing tags and empty list clears them`() {
        val entity = ApplicationEntity(
            id = 42L, uuid = "app-uuid", tenantId = 10L,
            clientId = "demoapp", name = "示例应用",
            type = "MachineToMachine", tags = "[\"ai-integration\"]"
        )
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(entity)

        service.updateApplication(
            "app-uuid",
            ApplicationUpdateReq(
                name = "示例应用", description = null, appType = null, redirectUris = listOf(),
                grantTypes = listOf(), scopes = listOf(), tokenEndpointAuthMethod = null,
                isDefaultLogin = null, logoUrl = null, homeUrl = null, privacyUrl = null,
                termsUrl = null, tags = null
            )
        )
        assertEquals("[\"ai-integration\"]", entity.tags, "tags=null 不更新")

        service.updateApplication(
            "app-uuid",
            ApplicationUpdateReq(
                name = "示例应用", description = null, appType = null, redirectUris = listOf(),
                grantTypes = listOf(), scopes = listOf(), tokenEndpointAuthMethod = null,
                isDefaultLogin = null, logoUrl = null, homeUrl = null, privacyUrl = null,
                termsUrl = null, tags = emptyList()
            )
        )
        assertNull(entity.tags, "tags=空数组清空")
    }

    @Test
    fun `tag filter compiles to portable quoted substring match`() {
        val entities = listOf(ApplicationEntity(id = 42L, uuid = "u1", type = "MachineToMachine"))
        `when`(
            applicationStore.pageAppsByTenantFilter(
                org.mockito.ArgumentMatchers.eq(10L),
                org.mockito.ArgumentMatchers.any(Condition::class.java) ?: DSL.noCondition(),
                org.mockito.ArgumentMatchers.anyCollection(),
                org.mockito.ArgumentMatchers.eq(1L),
                org.mockito.ArgumentMatchers.eq(20L)
            )
        ).thenReturn(tech.zhenbei.unilibs.rest.pagination.PageResult.of(entities, 1L, 1L, 20L))

        service.pageApplicationsByFilter(10L, null, null, null, 1, 20, tag = "ai-integration")

        val captor = ArgumentCaptor.forClass(Condition::class.java)
        verify(applicationStore).pageAppsByTenantFilter(
            org.mockito.ArgumentMatchers.eq(10L),
            captor.capture() ?: DSL.noCondition(),
            org.mockito.ArgumentMatchers.anyCollection(),
            org.mockito.ArgumentMatchers.eq(1L),
            org.mockito.ArgumentMatchers.eq(20L)
        )
        // LIKE 匹配值是绑定参数——用 renderInlined 内联后断言（参数化 SQL 文本不含字面值）
        val sql = DSL.using(SQLDialect.MYSQL).renderInlined(captor.value!!)
        assertTrue(sql.contains("TAGS"), sql)
        assertTrue(sql.contains("ai-integration"), sql)
    }

    @Test
    fun `type vocabulary round-trips both directions`() {
        assertEquals("Traditional", ApplicationTypeVocabulary.toInternal("WEB"))
        assertEquals("MachineToMachine", ApplicationTypeVocabulary.toInternal("service"))
        assertEquals("SERVICE", ApplicationTypeVocabulary.toExternal("MachineToMachine"))
        assertEquals("WEB", ApplicationTypeVocabulary.toExternal("Traditional"))
        assertEquals("NATIVE", ApplicationTypeVocabulary.toExternal("Native"))
        // 容错历史类型：原样往返
        assertEquals("Protected", ApplicationTypeVocabulary.toInternal("Protected"))
        assertEquals("Protected", ApplicationTypeVocabulary.toExternal("Protected"))
    }
}
