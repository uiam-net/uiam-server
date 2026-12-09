package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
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
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IOAuth2TokenService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService

/**
 * [ApplicationAdminServiceImpl] 密钥签发/重置与 grant 持久化测试
 * （integration-scenarios 022 / 031）。
 *
 * 纯 Mockito 单测，不启 Spring 上下文：
 * - 022：创建/重置只落 {bcrypt} 哈希，明文 cs- 前缀 secret 仅当次响应返回一次；
 * - 031：SERVICE 应用默认持久化 client_credentials grant（不再依赖手工 SQL 改库）；
 * - 053：findServiceAccountMembershipId 按 clientId 反查 SA membership。
 */
class ApplicationAdminServiceSecretTest {

    private val applicationStore = mock(ApplicationRepository::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val oAuth2TokenService = mock(IOAuth2TokenService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)

    // 测试用低强度 encoder：只验证 {bcrypt} 前缀契约与可校验性
    private val passwordEncoder = BCryptPasswordEncoder(4)

    private lateinit var service: ApplicationAdminServiceImpl

    @BeforeEach
    fun setUp() {
        service = ApplicationAdminServiceImpl(
            applicationStore = applicationStore,
            eventPublisher = eventPublisher,
            oAuth2TokenService = oAuth2TokenService,
            membershipRepository = membershipRepository,
            tenantService = tenantService,
            passwordEncoder = passwordEncoder
        )
    }

    private fun serviceReq(grantTypes: List<String> = emptyList()): ApplicationCreateReq =
        ApplicationCreateReq(
            code = "demoapp-app",
            name = "示例应用",
            description = "M2M integration",
            appType = "SERVICE",
            grantTypes = grantTypes,
            logoUrl = null,
            homeUrl = null,
            privacyUrl = null,
            termsUrl = null
        )

    private fun stubInsertSuccess() {
        `when`(applicationStore.insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)
    }

    // ------------------------------------------------------------------
    // 022: 一次性明文 secret
    // ------------------------------------------------------------------

    @Test
    fun `createApplication stores bcrypt hash and returns raw secret exactly once`() {
        stubInsertSuccess()

        val resp = service.createApplication(tenantId = "10", request = serviceReq())

        // 响应一次性携带明文（cs- 前缀，SecureRandom 口径）
        assertTrue(resp.clientSecret!!.startsWith("cs-"), "明文 secret 应带 cs- 前缀: ${resp.clientSecret}")
        assertTrue(resp.clientSecret!!.length >= 40, "cs- 前缀 + 32 字节 base64url 至少 43 字符")
        assertNotNull(resp.secretExposedAt, "响应应携带 secret_exposed_at 一次性提示语义")
        assertEquals("demoapp-app", resp.clientId)

        // 落库只存 {bcrypt} 哈希
        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        val stored = captor.value
        assertTrue(stored.secret!!.startsWith("{bcrypt}"), "落库必须是 {bcrypt} 哈希")
        assertTrue(
            passwordEncoder.matches(resp.clientSecret!!, stored.secret!!.removePrefix("{bcrypt}")),
            "落库哈希必须能验证返回的明文"
        )
    }

    @Test
    fun `resetSecret replaces hash so old secret is invalidated`() {
        stubInsertSuccess()
        val created = service.createApplication(tenantId = "10", request = serviceReq())

        // resetSecret 先按 uuid/id 查回应用：直接返回创建时捕获的落库实体
        val stored = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(stored.capture() ?: ApplicationEntity())
        `when`(applicationStore.findAppByUuidOrId("any-id")).thenReturn(stored.value)
        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)

        val reset = service.resetSecret("any-id")!!

        assertTrue(reset.clientSecret!!.startsWith("cs-"))
        assertTrue(reset.clientSecret != created.clientSecret!!, "重置必须产生全新 secret")

        val updated = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).updateApp(updated.capture() ?: ApplicationEntity())
        assertTrue(updated.value.secret!!.startsWith("{bcrypt}"))
        assertTrue(
            passwordEncoder.matches(reset.clientSecret!!, updated.value.secret!!.removePrefix("{bcrypt}")),
            "新哈希必须验证新明文（旧哈希已被替换 → 旧 secret 立即失效）"
        )
    }

    // ------------------------------------------------------------------
    // 031: grant_types / scopes 持久化
    // ------------------------------------------------------------------

    @Test
    fun `createApplication persists client_credentials by default for SERVICE app`() {
        stubInsertSuccess()

        service.createApplication(tenantId = "10", request = serviceReq())

        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        val stored = captor.value
        assertTrue(
            stored.allowedGrantTypes!!.contains("client_credentials"),
            "SERVICE 应用默认 grant_types 必须含 client_credentials: ${stored.allowedGrantTypes}"
        )
        assertTrue(stored.isS2sEnabled, "SERVICE 应用应开启 S2S")
    }

    @Test
    fun `createApplication respects explicit grantTypes`() {
        stubInsertSuccess()

        service.createApplication(tenantId = "10", request = serviceReq(grantTypes = listOf("client_credentials")))

        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        assertEquals("""["client_credentials"]""", captor.value.allowedGrantTypes)
    }

    // ------------------------------------------------------------------
    // 033/053: SA membership 反查
    // ------------------------------------------------------------------

    @Test
    fun `createApplication creates service account membership for M2M app`() {
        stubInsertSuccess()

        service.createApplication(tenantId = "10", request = serviceReq())

        val membershipCaptor = ArgumentCaptor.forClass(MembershipEntity::class.java)
        verify(membershipRepository).insertMembership(membershipCaptor.capture() ?: MembershipEntity())
        val sa = membershipCaptor.value
        assertEquals(MembershipEntity.MEMBER_TYPE_SERVICE_ACCOUNT, sa.memberType)
        assertEquals("sa-demoapp-app", sa.username)
    }

    @Test
    fun `findServiceAccountMembershipId resolves via application clientId`() {
        stubInsertSuccess()
        service.createApplication(tenantId = "10", request = serviceReq())

        val stored = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(stored.capture() ?: ApplicationEntity())
        `when`(applicationStore.findAppByUuidOrId("any-id")).thenReturn(stored.value)
        `when`(applicationStore.findServiceAccountMembershipIdByClientId("demoapp-app")).thenReturn(777L)

        assertEquals(777L, service.findServiceAccountMembershipId("any-id"))
    }
}
