package net.uiam.connector.core.service

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.*
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authn.domain.enums.LoginTypeEnum
import net.uiam.authn.domain.event.LoginSucceededEvent
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.connector.core.api.ConnectorConfig
import net.uiam.connector.core.api.ConnectorProvider
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.connector.core.domain.entity.ConnectorConfigEntity
import net.uiam.connector.core.domain.entity.SocialIdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.Feature
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.space.ISpaceFeatureService
import net.uiam.core.service.user.ISpaceService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * P1-2 unionid 身份解析：精确命中 → unionid 合并补绑 → 冲突报错 → 完全 miss。
 */
class SocialLoginServiceTest {

    /** resolveIdentity/jitProvisionAndBind 是 protected，经子类暴露；@Service 字段是 public var */
    private class Exposed : SocialLoginService() {
        fun resolve(tenantId: Long, connectorType: String, socialUser: SocialUserInfo) =
            resolveIdentity(tenantId, connectorType, socialUser)
        fun jit(spaceId: Long, connectorType: String, socialUser: SocialUserInfo) =
            jitProvisionAndBind(spaceId, connectorType, socialUser)
    }

    /** connector-core 测试可见的最小配置载体（WeappConfig 在 weapp 模块，反向依赖不可用） */
    private class FakeConfig : ConnectorConfig()

    private val identityService = mock(SocialIdentityService::class.java)
    private val configService = mock(ConnectorConfigService::class.java)
    private val tokenIssuer = mock(SocialTokenService::class.java)
    private val spaceRepository = mock(net.uiam.core.repository.SpaceRepository::class.java)
    private val membershipInternalService = mock(IMembershipInternalService::class.java)
    private val spaceFeatureService = mock(ISpaceFeatureService::class.java)
    private val spaceService = mock(ISpaceService::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val service = Exposed()

    init {
        service.identityService = identityService
    }

    private fun codeLoginService(jit: Boolean) = Exposed().apply {
        configService = this@SocialLoginServiceTest.configService
        identityService = this@SocialLoginServiceTest.identityService
        tokenIssuer = this@SocialLoginServiceTest.tokenIssuer
        spaceRepository = this@SocialLoginServiceTest.spaceRepository
        membershipInternalService = this@SocialLoginServiceTest.membershipInternalService
        spaceFeatureService = this@SocialLoginServiceTest.spaceFeatureService
        spaceService = this@SocialLoginServiceTest.spaceService
        eventPublisher = this@SocialLoginServiceTest.eventPublisher
        jitProvisioningEnabled = jit
    }

    private fun binding(userId: Long?, unionId: String? = null) = SocialIdentityEntity(
        id = 1L, uuid = "b-uuid", userId = userId, connectorType = "weoa",
        providerUserId = "oa-openid", unionId = unionId,
    )

    @Test
    fun `精确命中 openid 时直接返回既有绑定`() {
        val existing = binding(100L)
        val user = SocialUserInfo(providerUserId = "wx-openid", unionId = "union-1")
        `when`(identityService.findByProviderUserId("weapp", "wx-openid")).thenReturn(existing)

        val result = service.resolve(10L, "weapp", user)

        assertSame(existing, result?.identity)
        assertEquals(IdentityResolution.EXISTING, result?.outcome)
        verify(identityService).findByProviderUserId("weapp", "wx-openid")
        verifyNoMoreInteractions(identityService)
    }

    @Test
    fun `openid miss 且 unionid 租户内唯一命中时向既有身份补录绑定`() {
        val user = SocialUserInfo(providerUserId = "wx-openid", unionId = "union-1")
        `when`(identityService.findByProviderUserId("weapp", "wx-openid")).thenReturn(null)
        `when`(identityService.findByUnionId("union-1", 10L))
            .thenReturn(listOf(binding(100L, "union-1"), binding(100L, "union-1")))
        val merged = binding(100L, "union-1")
        `when`(identityService.bind(100L, "weapp", user)).thenReturn(merged)

        val result = service.resolve(10L, "weapp", user)

        assertSame(merged, result?.identity)
        assertEquals(IdentityResolution.MERGED, result?.outcome)
        verify(identityService).bind(100L, "weapp", user)
    }

    @Test
    fun `unionid 命中租户内多个不同身份时报数据冲突`() {
        val user = SocialUserInfo(providerUserId = "wx-openid", unionId = "union-1")
        `when`(identityService.findByProviderUserId("weapp", "wx-openid")).thenReturn(null)
        `when`(identityService.findByUnionId("union-1", 10L))
            .thenReturn(listOf(binding(100L, "union-1"), binding(200L, "union-1")))

        val ex = assertThrows(ProblemException::class.java) { service.resolve(10L, "weapp", user) }
        assertTrue(ex.message!!.contains("unionid"))
    }

    @Test
    fun `unionid 只在登录租户内解析 - 其他租户的绑定不可见时不补录`() {
        val user = SocialUserInfo(providerUserId = "wx-openid", unionId = "union-1")
        `when`(identityService.findByProviderUserId("weapp", "wx-openid")).thenReturn(null)
        // D1：登录租户 10 内无绑定（绑定在别的租户）→ 不跨企业合并，交由调用方 JIT/报错
        `when`(identityService.findByUnionId("union-1", 10L)).thenReturn(emptyList())

        assertNull(service.resolve(10L, "weapp", user))
        verify(identityService, never()).bind(anyLong(), any(String::class.java) ?: "", any(SocialUserInfo::class.java) ?: user)
    }

    @Test
    fun `完全 miss 时返回 null 交由调用方处理`() {
        val user = SocialUserInfo(providerUserId = "wx-openid", unionId = null)
        `when`(identityService.findByProviderUserId("weapp", "wx-openid")).thenReturn(null)

        assertNull(service.resolve(10L, "weapp", user))
        verify(identityService).findByProviderUserId("weapp", "wx-openid")
        verifyNoMoreInteractions(identityService)
    }

    @Test
    fun `JIT 建户绑定到 identityId 而非 membership id`() {
        val membershipInternalService = mock(IMembershipInternalService::class.java)
        val spaceService = mock(ISpaceService::class.java)
        service.membershipInternalService = membershipInternalService
        service.spaceService = spaceService
        service.jitProvisioningEnabled = true

        val user = SocialUserInfo(providerUserId = "oX-1", unionId = "uX-1")
        val membership = MembershipEntity(
            id = 77L, tenantId = 10L, spaceId = 5L,
            username = "weapp-oX-1", identityId = 999L,
        )
        val space = mock(SpaceResp::class.java)
        `when`(space.internalTenantId).thenReturn(10L)
        `when`(spaceService.getById(5L)).thenReturn(space)
        `when`(membershipInternalService.createWithProfile(
            tenantId = 10L, spaceId = 5L, username = "weapp-oX-1",
            phone = null, displayName = null, externalId = "oX-1",
        )).thenReturn(membership)
        val bound = binding(999L)
        `when`(identityService.bind(999L, "weapp", user)).thenReturn(bound)

        val identity = service.jit(5L, "weapp", user)

        assertSame(bound, identity)
        verify(identityService).bind(999L, "weapp", user)
        verify(identityService, never()).bind(77L, "weapp", user)
    }

    // ================================ resolveOrProvisionIdentity（task-8 公共管道） ================================

    @Test
    fun `公共管道 - 精确命中既有绑定时不建户`() {
        val user = SocialUserInfo(providerUserId = "oX", unionId = null)
        `when`(spaceRepository.findSpaceById(5L)).thenReturn(ciamSpace())
        `when`(identityService.findByProviderUserId("weoa", "oX")).thenReturn(binding(999L))

        val result = codeLoginService(jit = true).resolveOrProvisionIdentity(5L, "weoa", user)

        assertEquals(999L, result.identity.userId)
        assertEquals(IdentityResolution.EXISTING, result.outcome)
        verify(membershipInternalService, never()).createWithProfile(
            anyLong(), anyLong(), any(String::class.java) ?: "", any(), any(), any(), any(String::class.java) ?: "", any(),
        )
    }

    @Test
    fun `公共管道 - miss 且 unionid 租户内唯一命中时补录并分型 MERGED`() {
        val user = SocialUserInfo(providerUserId = "oX", unionId = "uX")
        `when`(spaceRepository.findSpaceById(5L)).thenReturn(ciamSpace())
        `when`(identityService.findByProviderUserId("weoa", "oX")).thenReturn(null)
        `when`(identityService.findByUnionId("uX", 10L)).thenReturn(listOf(binding(100L, "uX")))
        val merged = binding(100L, "uX")
        `when`(identityService.bind(100L, "weoa", user)).thenReturn(merged)

        val result = codeLoginService(jit = true).resolveOrProvisionIdentity(5L, "weoa", user)

        assertSame(merged, result.identity)
        assertEquals(IdentityResolution.MERGED, result.outcome)
        verify(membershipInternalService, never()).createWithProfile(
            anyLong(), anyLong(), any(String::class.java) ?: "", any(), any(), any(), any(String::class.java) ?: "", any(),
        )
    }

    @Test
    fun `公共管道 - miss 且 unionid 无命中时走 JIT 新建并分型 CREATED（R1-I1）`() {
        val user = SocialUserInfo(providerUserId = "oX", unionId = "uX")
        `when`(spaceRepository.findSpaceById(5L)).thenReturn(ciamSpace())
        `when`(identityService.findByProviderUserId("weoa", "oX")).thenReturn(null)
        // unionid 租户内无命中 → 不能因"携带 unionid"误判为 MERGED
        `when`(identityService.findByUnionId("uX", 10L)).thenReturn(emptyList())
        stubJitProvision("weoa", "oX", user)

        val result = codeLoginService(jit = true).resolveOrProvisionIdentity(5L, "weoa", user)

        assertEquals(IdentityResolution.CREATED, result.outcome)
        assertEquals(999L, result.identity.userId)
    }

    @Test
    fun `公共管道 - miss 且无 unionid 时走 JIT 新建并分型 CREATED`() {
        val user = SocialUserInfo(providerUserId = "oX")
        `when`(spaceRepository.findSpaceById(5L)).thenReturn(ciamSpace())
        `when`(identityService.findByProviderUserId("weoa", "oX")).thenReturn(null)
        stubJitProvision("weoa", "oX", user)

        val result = codeLoginService(jit = true).resolveOrProvisionIdentity(5L, "weoa", user)

        assertEquals(IdentityResolution.CREATED, result.outcome)
        assertEquals(999L, result.identity.userId)
    }

    @Test
    fun `公共管道 - miss 且 JIT 关闭时抛 SOCIAL_IDENTITY_NOT_FOUND`() {
        val user = SocialUserInfo(providerUserId = "oX")
        `when`(spaceRepository.findSpaceById(5L)).thenReturn(ciamSpace())
        `when`(identityService.findByProviderUserId("weoa", "oX")).thenReturn(null)

        val ex = assertThrows(ProblemException::class.java) {
            codeLoginService(jit = false).resolveOrProvisionIdentity(5L, "weoa", user)
        }
        assertEquals(ErrorCodeEnum.SOCIAL_IDENTITY_NOT_FOUND.problemCode, ex.code)
    }

    /** JIT 建户桩：space 5 → tenant 10，createWithProfile 产 identityId=999 的 membership */
    private fun stubJitProvision(connectorType: String, providerUserId: String, user: SocialUserInfo) {
        val space = mock(SpaceResp::class.java)
        `when`(space.internalTenantId).thenReturn(10L)
        `when`(spaceService.getById(5L)).thenReturn(space)
        `when`(membershipInternalService.createWithProfile(
            tenantId = 10L, spaceId = 5L, username = "$connectorType-$providerUserId",
            phone = null, displayName = null, externalId = providerUserId,
        )).thenReturn(MembershipEntity(id = 77L, tenantId = 10L, spaceId = 5L, username = "$connectorType-$providerUserId", identityId = 999L))
        `when`(identityService.bind(999L, connectorType, user)).thenReturn(binding(999L))
    }

    // ================================ handleCodeLogin（P1-1） ================================

    private fun stubWeappProvider(jsCode: String, socialUser: SocialUserInfo) {
        val provider = mock(ConnectorProvider::class.java)
        val config = FakeConfig()
        val entity = mock(ConnectorConfigEntity::class.java)
        `when`(configService.getEnabledConfigOrThrow(5L, "weapp")).thenReturn(entity to provider)
        `when`(configService.parseConfig(entity, provider)).thenReturn(config)
        `when`(provider.code2session(config, jsCode)).thenReturn(socialUser)
        // D1：unionid 解析的登录租户（space 5 → tenant 10）
        `when`(spaceRepository.findSpaceById(5L)).thenReturn(ciamSpace())
    }

    private fun ciamSpace() = SpaceEntity(id = 5L, tenantId = 10L, code = "default", tier = "tenant", mode = "ciam")
    private fun crmTenant() = TenantEntity(id = 10L, code = "crm-40101", name = "CRM 40101")
    private fun membership77() =
        MembershipEntity(id = 77L, tenantId = 10L, spaceId = 5L, username = "weapp-oX", identityId = 999L)

    @Test
    fun `code 登录 - 已有绑定且租户内有 membership 时直接签发 token`() {
        val user = SocialUserInfo(providerUserId = "oX", unionId = "uX")
        stubWeappProvider("js-1", user)
        `when`(identityService.findByProviderUserId("weapp", "oX")).thenReturn(binding(999L))
        val membership = membership77()
        `when`(tokenIssuer.resolveSession(5L, 999L))
            .thenReturn(SocialTokenService.SocialSession(ciamSpace(), crmTenant(), membership))
        val token = AuthTokenResp(accessToken = "at", expiresIn = 300L)
        `when`(tokenIssuer.issue(ciamSpace(), crmTenant(), membership, "b-uuid", user)).thenReturn(token)

        val result = codeLoginService(jit = true).handleCodeLogin(5L, "weapp", "js-1")

        assertEquals(999L, result.identity.userId)
        assertSame(token, result.token)
        verify(membershipInternalService, never()).createWithIdentity(
            anyLong(), anyLong(), any(String::class.java) ?: "", anyLong(), any(String::class.java) ?: "", any(),
        )
    }

    @Test
    fun `code 登录 - 绑定命中但租户无 membership 且 JIT 关闭时不建户不签发`() {
        val user = SocialUserInfo(providerUserId = "oX")
        stubWeappProvider("js-1", user)
        `when`(identityService.findByProviderUserId("weapp", "oX")).thenReturn(binding(999L))
        `when`(tokenIssuer.resolveSession(5L, 999L))
            .thenReturn(SocialTokenService.SocialSession(ciamSpace(), crmTenant(), null))

        val result = codeLoginService(jit = false).handleCodeLogin(5L, "weapp", "js-1")

        assertNull(result.token)
        assertNull(result.membership)
        verify(membershipInternalService, never()).createWithIdentity(
            anyLong(), anyLong(), any(String::class.java) ?: "", anyLong(), any(String::class.java) ?: "", any(),
        )
    }

    @Test
    fun `code 登录 - JIT 开启且 SELF_REGISTRATION 放行时经 createWithIdentity 复用 identity 建户`() {
        val user = SocialUserInfo(providerUserId = "oX", unionId = "uX")
        stubWeappProvider("js-1", user)
        `when`(identityService.findByProviderUserId("weapp", "oX")).thenReturn(binding(999L))
        // 第一次 resolveSession：membership=null；createWithIdentity 后复查：有
        val created = MembershipEntity(id = 88L, tenantId = 10L, spaceId = 5L, username = "weapp-oX", identityId = 999L)
        `when`(tokenIssuer.resolveSession(5L, 999L))
            .thenReturn(SocialTokenService.SocialSession(ciamSpace(), crmTenant(), null))
            .thenReturn(SocialTokenService.SocialSession(ciamSpace(), crmTenant(), created))
        `when`(membershipInternalService.createWithIdentity(
            tenantId = 10L, spaceId = 5L, username = "weapp-oX",
            identityId = 999L, memberType = "member", externalId = "oX",
        )).thenReturn(created)
        val token = AuthTokenResp(accessToken = "at", expiresIn = 300L)
        `when`(tokenIssuer.issue(ciamSpace(), crmTenant(), created, "b-uuid", user)).thenReturn(token)

        val result = codeLoginService(jit = true).handleCodeLogin(5L, "weapp", "js-1")

        verify(spaceFeatureService).assertFeatureEnabled(5L, Feature.SELF_REGISTRATION)
        verify(membershipInternalService).createWithIdentity(10L, 5L, "weapp-oX", 999L, "member", "oX")
        assertSame(token, result.token)
    }

    // ================================ 登录成功事件（社交路径补盲） ================================

    @Test
    fun `code 登录成功发布 LoginSucceededEvent 供风控消费`() {
        val user = SocialUserInfo(providerUserId = "oX", unionId = "uX")
        stubWeappProvider("js-1", user)
        `when`(identityService.findByProviderUserId("weapp", "oX")).thenReturn(binding(999L))
        val membership = membership77()
        `when`(tokenIssuer.resolveSession(5L, 999L))
            .thenReturn(SocialTokenService.SocialSession(ciamSpace(), crmTenant(), membership))
        `when`(tokenIssuer.issue(ciamSpace(), crmTenant(), membership, "b-uuid", user))
            .thenReturn(AuthTokenResp(accessToken = "at", expiresIn = 300L))

        codeLoginService(jit = true).handleCodeLogin(5L, "weapp", "js-1")

        val captor = ArgumentCaptor.forClass(LoginSucceededEvent::class.java)
        verify(eventPublisher).publishEvent(captor.capture())
        val event = captor.value
        assertEquals("weapp:oX", event.identifier)
        assertEquals("weapp-oX", event.username)
        assertEquals(10L, event.tenantId)
        assertEquals(77L, event.identityId)
        assertEquals(LoginTypeEnum.SOCIAL, event.loginType)
        assertEquals("weapp", event.provider)
    }

    @Test
    fun `code 登录租户内无 membership 时不发布登录成功事件`() {
        val user = SocialUserInfo(providerUserId = "oX")
        stubWeappProvider("js-1", user)
        `when`(identityService.findByProviderUserId("weapp", "oX")).thenReturn(binding(999L))
        `when`(tokenIssuer.resolveSession(5L, 999L))
            .thenReturn(SocialTokenService.SocialSession(ciamSpace(), crmTenant(), null))

        codeLoginService(jit = false).handleCodeLogin(5L, "weapp", "js-1")

        verify(eventPublisher, never()).publishEvent(any(LoginSucceededEvent::class.java))
    }
}
