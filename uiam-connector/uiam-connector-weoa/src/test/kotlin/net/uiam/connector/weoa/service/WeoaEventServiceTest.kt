package net.uiam.connector.weoa.service

import me.chanjar.weixin.mp.api.WxMpService
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.anyLong
import org.mockito.Mockito.doThrow
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.mockito.verification.VerificationMode
import org.springframework.context.ApplicationEventPublisher
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import net.uiam.connector.core.api.ConnectorProvider
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.connector.core.domain.entity.ConnectorConfigEntity
import net.uiam.connector.core.domain.entity.SocialIdentityEntity
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.connector.core.service.IdentityResolution
import net.uiam.connector.core.service.IdentityResolutionResult
import net.uiam.connector.core.service.SocialIdentityService
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.connector.weoa.WeoaConfig
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.Feature
import net.uiam.core.domain.event.IdentityCreatedEvent
import net.uiam.core.domain.event.IdentityLinkedEvent
import net.uiam.core.domain.event.IdentityRecognizedEvent
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.space.ISpaceFeatureService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Duration

/**
 * weoa 公众号事件接入（task-8）：
 * 验签 / 白名单 / MessageId 去重 / 身份解析与 JIT 门控 / identity.* 事件发布。
 */
class WeoaEventServiceTest {

    /** buildWxService 是 protected open：测试子类注入 mock WxMpService（checkSignature 可控） */
    private class ExposedService(
        configService: ConnectorConfigService,
        socialLoginService: SocialLoginService,
        identityService: SocialIdentityService,
        spaceRepository: SpaceRepository,
        tenantRepository: TenantRepository,
        redisTemplate: RedisTemplate<String, Any>,
        eventPublisher: ApplicationEventPublisher,
        private val wxService: WxMpService,
    ) : WeoaEventService(
        configService, socialLoginService, identityService, spaceRepository, tenantRepository,
        redisTemplate, eventPublisher,
    ) {
        override fun buildWxService(config: WeoaConfig): WxMpService = wxService
    }

    private val configService = mock(ConnectorConfigService::class.java)
    private val socialLoginService = mock(SocialLoginService::class.java)
    private val identityService = mock(SocialIdentityService::class.java)
    private val spaceRepository = mock(SpaceRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, Any>
    private val valueOps = mock(ValueOperations::class.java) as ValueOperations<String, Any>
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val wxService = mock(WxMpService::class.java)
    private val spaceFeatureService = mock(ISpaceFeatureService::class.java)

    private lateinit var service: ExposedService

    @BeforeEach
    fun setUp() {
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        service = ExposedService(
            configService, socialLoginService, identityService, spaceRepository, tenantRepository,
            redisTemplate, eventPublisher, wxService,
        ).apply { spaceFeatureService = this@WeoaEventServiceTest.spaceFeatureService }
        stubWeoaConnector()
    }

    private fun stubWeoaConnector() {
        val space = SpaceEntity(
            id = 5L, uuid = "space-uuid-1", tenantId = 10L,
            code = "default", tier = "tenant", mode = "ciam",
        )
        `when`(spaceRepository.findSpaceByUuid("space-uuid-1")).thenReturn(space)
        val entity = mock(ConnectorConfigEntity::class.java)
        val provider = mock(ConnectorProvider::class.java)
        `when`(configService.getEnabledConfigOrThrow(5L, "weoa")).thenReturn(entity to provider)
        `when`(configService.parseConfig(entity, provider))
            .thenReturn(WeoaConfig(appId = "wx-app", appSecret = "s", token = "tok", aesKey = "aes"))
        `when`(wxService.checkSignature("sig", "1700000000", "nonce-1")).thenReturn(true)
        `when`(tenantRepository.findTenantById(10L)).thenReturn(
            TenantEntity(id = 10L, uuid = "tenant-uuid-1", code = "crm-1001", name = "CRM 1001"),
        )
    }

    // ================================ matcher/captor 助手 ================================
    // Kotlin 非空参数下 eq()/any() 的返回值会触发 Intrinsics NPE——统一走
    // "any(Class) ?: 默认值" 全 matcher 桩与 captor 断言（同 WebhookEventListenerTest 约定）。

    private fun stubDedup(first: Boolean) {
        `when`(
            valueOps.setIfAbsent(
                any(String::class.java) ?: "",
                any() ?: "1",
                any(Duration::class.java) ?: Duration.ofHours(24),
            )
        ).thenReturn(first)
    }

    /** capture 全部去重 key（按调用次数断言 + key 形状断言） */
    private fun verifyDedupKeys(wantedTimes: VerificationMode): List<String> {
        val keyCaptor = ArgumentCaptor.forClass(String::class.java)
        @Suppress("UNCHECKED_CAST")
        val valCaptor = ArgumentCaptor.forClass(Any::class.java) as ArgumentCaptor<Any>
        val durCaptor = ArgumentCaptor.forClass(Duration::class.java)
        verify(valueOps, wantedTimes).setIfAbsent(
            keyCaptor.capture() ?: "",
            valCaptor.capture() ?: "1",
            durCaptor.capture() ?: Duration.ofHours(24),
        )
        return keyCaptor.allValues
    }

    /** any(SocialUserInfo::class.java) 对 Kotlin 非空参数的兜底 */
    private fun anySocialUser(): SocialUserInfo =
        any(SocialUserInfo::class.java) ?: SocialUserInfo(providerUserId = "oX-1")

    private fun stubResolve(identity: SocialIdentityEntity?, outcome: IdentityResolution) {
        `when`(
            socialLoginService.resolveOrProvisionIdentity(
                anyLong(), any(String::class.java) ?: "", anySocialUser(),
            )
        ).thenReturn(IdentityResolutionResult(identity ?: binding(999L), outcome))
    }

    private fun stubResolveThrow(e: ProblemException) {
        `when`(
            socialLoginService.resolveOrProvisionIdentity(
                anyLong(), any(String::class.java) ?: "", anySocialUser(),
            )
        ).thenThrow(e)
    }

    private fun verifyResolveNever() {
        verify(socialLoginService, never()).resolveOrProvisionIdentity(
            anyLong(), any(String::class.java) ?: "", anySocialUser(),
        )
    }

    private fun eventXml(event: String, openid: String = "oX-1", createTime: Long = 1700000000L) =
        """<xml>
            <ToUserName><![CDATA[gh_demo]]></ToUserName>
            <FromUserName><![CDATA[$openid]]></FromUserName>
            <CreateTime>$createTime</CreateTime>
            <MsgType><![CDATA[event]]></MsgType>
            <Event><![CDATA[$event]]></Event>
        </xml>"""

    private fun textXml(openid: String = "oX-1", content: String = "hello", msgId: Long = 9001L) =
        """<xml>
            <ToUserName><![CDATA[gh_demo]]></ToUserName>
            <FromUserName><![CDATA[$openid]]></FromUserName>
            <CreateTime>1700000001</CreateTime>
            <MsgType><![CDATA[text]]></MsgType>
            <Content><![CDATA[$content]]></Content>
            <MsgId>$msgId</MsgId>
        </xml>"""

    /** 在 subscribe 事件 XML 中追加 UnionId 节点（模拟公众号绑定开放平台且平台下发的形态） */
    private fun withUnionId(xml: String, unionId: String) = xml.replace(
        "<Event><![CDATA[subscribe]]></Event>",
        "<Event><![CDATA[subscribe]]></Event>\n<UnionId><![CDATA[$unionId]]></UnionId>",
    )

    private fun binding(userId: Long?) = SocialIdentityEntity(
        id = 1L, uuid = "b-uuid", userId = userId, connectorType = "weoa", providerUserId = "oX-1",
    )

    // ================================ GET URL 验证 ================================

    @Test
    fun `URL 验证 - 验签通过时原样返回 echostr`() {
        val echo = service.verify("space-uuid-1", "sig", "1700000000", "nonce-1", "echo-123")

        assertEquals("echo-123", echo)
        verify(wxService).checkSignature("sig", "1700000000", "nonce-1")
    }

    @Test
    fun `URL 验证 - 验签失败时拒绝`() {
        `when`(wxService.checkSignature("bad", "1700000000", "nonce-1")).thenReturn(false)

        val ex = assertThrows(ProblemException::class.java) {
            service.verify("space-uuid-1", "bad", "1700000000", "nonce-1", "echo-123")
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, ex.code)
    }

    // ================================ POST 事件推送 ================================

    @Test
    fun `subscribe - openid 既有绑定时发布 identity recognized`() {
        stubDedup(first = true)
        val existing = binding(999L)
        `when`(identityService.findByProviderUserId("weoa", "oX-1")).thenReturn(existing)

        val reply = service.receive("space-uuid-1", "sig", "1700000000", "nonce-1", eventXml("subscribe"))

        assertEquals("success", reply)
        // R1 Minor 1：命中路径短路复用为 EXISTING 分型，不进管道（无重复查询）
        verifyResolveNever()
        val captor = ArgumentCaptor.forClass(IdentityRecognizedEvent::class.java)
        verify(eventPublisher).publishEvent(captor.capture())
        val event = captor.value
        assertEquals(10L, event.tenantId)
        assertEquals(5L, event.spaceId)
        assertEquals("b-uuid", event.identityUuid)
        assertEquals("crm-1001", event.tenantCode)
        assertEquals("space-uuid-1", event.spaceUuid)
        assertEquals("oX-1", event.openid)
        assertNull(event.unionid, "微信事件推送只有 openid，unionid 为空")
        assertEquals("weoa", event.connectorType)
        assertEquals("subscribe", event.weixinEvent)
        verify(spaceFeatureService, never()).assertFeatureEnabled(5L, Feature.SELF_REGISTRATION)
    }

    @Test
    fun `subscribe - miss 且 JIT 门控放行时发布 identity created`() {
        stubDedup(first = true)
        `when`(identityService.findByProviderUserId("weoa", "oX-1")).thenReturn(null)
        stubResolve(binding(777L), IdentityResolution.CREATED)

        val reply = service.receive("space-uuid-1", "sig", "1700000000", "nonce-1", eventXml("subscribe"))

        assertEquals("success", reply)
        verify(spaceFeatureService).assertFeatureEnabled(5L, Feature.SELF_REGISTRATION)
        val captor = ArgumentCaptor.forClass(IdentityCreatedEvent::class.java)
        verify(eventPublisher).publishEvent(captor.capture())
        assertEquals("b-uuid", captor.value.identityUuid)
    }

    @Test
    fun `subscribe - unionid 无命中走 JIT 新建时分型为 created 而非 linked（R1-I1）`() {
        stubDedup(first = true)
        `when`(identityService.findByProviderUserId("weoa", "oX-1")).thenReturn(null)
        // 管道真实路径是 CREATED（unionid 无命中 → JIT 新建），事件侧必须照实分型
        stubResolve(binding(777L), IdentityResolution.CREATED)
        // 模拟开放平台下发 unionid 的报文（曾导致按"携带 unionid"误判 linked）
        val xml = withUnionId(eventXml("subscribe"), "union-1")

        val reply = service.receive("space-uuid-1", "sig", "1700000000", "nonce-1", xml)

        assertEquals("success", reply)
        val captor = ArgumentCaptor.forClass(Any::class.java)
        verify(eventPublisher, times(1)).publishEvent(captor.capture() ?: Any())
        assertTrue(
            captor.value is IdentityCreatedEvent,
            "unionid 无命中 JIT 新建应发 created，实际: ${captor.value::class.simpleName}",
        )
    }

    @Test
    fun `subscribe - SELF_REGISTRATION 门控拒绝时不解析不发布`() {
        stubDedup(first = true)
        `when`(identityService.findByProviderUserId("weoa", "oX-1")).thenReturn(null)
        doThrow(
            ProblemException(ErrorCodeEnum.FEATURE_DISABLED.problemCode, "功能 '自注册' 在当前空间未启用")
        ).`when`(spaceFeatureService).assertFeatureEnabled(5L, Feature.SELF_REGISTRATION)

        val reply = service.receive("space-uuid-1", "sig", "1700000000", "nonce-1", eventXml("subscribe"))

        assertEquals("success", reply, "事件通道对微信恒返 success")
        verifyResolveNever()
        verifyNoInteractions(eventPublisher)
    }

    @Test
    fun `subscribe - miss 且 JIT 关闭时不建户不发布且对微信返 success`() {
        stubDedup(first = true)
        `when`(identityService.findByProviderUserId("weoa", "oX-1")).thenReturn(null)
        stubResolveThrow(
            ProblemException(ErrorCodeEnum.SOCIAL_IDENTITY_NOT_FOUND.problemCode, "No UIAM account bound")
        )

        val reply = service.receive("space-uuid-1", "sig", "1700000000", "nonce-1", eventXml("subscribe"))

        assertEquals("success", reply, "事件通道对微信恒返 success（重试无意义）")
        // 业务性跳过：保留去重标记（本次已定性，重试无意义）
        verify(redisTemplate, never()).delete(any(String::class.java) ?: "")
        verifyNoInteractions(eventPublisher)
    }

    @Test
    fun `unionid 命中补录绑定时发布 identity linked`() {
        stubDedup(first = true)
        `when`(identityService.findByProviderUserId("weoa", "oX-1")).thenReturn(null)
        stubResolve(
            SocialIdentityEntity(
                id = 2L, uuid = "m-uuid", userId = 999L, connectorType = "weoa",
                providerUserId = "oX-1", unionId = "union-1",
            ),
            IdentityResolution.MERGED,
        )
        // 微信事件若携带 unionid（公众号绑定开放平台场景），fromXml 可解析出 unionid 字段
        val xml = withUnionId(eventXml("subscribe"), "union-1")

        service.receive("space-uuid-1", "sig", "1700000000", "nonce-1", xml)

        val captor = ArgumentCaptor.forClass(IdentityLinkedEvent::class.java)
        verify(eventPublisher).publishEvent(captor.capture())
        assertEquals("m-uuid", captor.value.identityUuid)
        assertEquals("union-1", captor.value.unionid)
    }

    @Test
    fun `重复 MessageId 幂等 - 第二次推送直接吞掉`() {
        stubDedup(first = false)

        val reply = service.receive("space-uuid-1", "sig", "1700000000", "nonce-1", textXml(msgId = 9001L))

        assertEquals("success", reply)
        val keys = verifyDedupKeys(times(1))
        assertTrue(keys.single() == "connector:weoa:evt:9001", "去重 key 契约: $keys")
        verify(identityService, never()).findByProviderUserId("weoa", "oX-1")
        verifyNoInteractions(eventPublisher)
    }

    @Test
    fun `白名单外事件 - CLICK 菜单点击直接吞掉不解析不发布`() {
        stubDedup(first = true)

        val reply = service.receive("space-uuid-1", "sig", "1700000000", "nonce-1", eventXml("CLICK"))

        assertEquals("success", reply)
        verify(identityService, never()).findByProviderUserId("weoa", "oX-1")
        verifyResolveNever()
        verifyNoInteractions(eventPublisher)
    }

    @Test
    fun `text 消息 - 同样走身份解析并发布事件`() {
        stubDedup(first = true)
        val existing = binding(999L)
        `when`(identityService.findByProviderUserId("weoa", "oX-1")).thenReturn(existing)

        val reply = service.receive("space-uuid-1", "sig", "1700000000", "nonce-1", textXml())

        assertEquals("success", reply)
        val captor = ArgumentCaptor.forClass(IdentityRecognizedEvent::class.java)
        verify(eventPublisher).publishEvent(captor.capture())
        assertEquals("text", captor.value.weixinEvent, "事件名 echo 微信 MsgType")
    }

    @Test
    fun `处理抛非业务异常 - 清除去重标记并上抛让重推可重试（R1-I2）`() {
        stubDedup(first = true)
        `when`(identityService.findByProviderUserId("weoa", "oX-1")).thenReturn(null)
        doThrow(RuntimeException("unexpected failure")).`when`(spaceFeatureService)
            .assertFeatureEnabled(5L, Feature.SELF_REGISTRATION)

        assertThrows(RuntimeException::class.java) {
            service.receive("space-uuid-1", "sig", "1700000000", "nonce-1", eventXml("subscribe"))
        }
        // 标记被清除 → 真实事务回滚后，微信重推不会被幂等吞掉，可重新处理
        verify(redisTemplate).delete("connector:weoa:evt:oX-1:subscribe:1700000000")
        verifyNoInteractions(eventPublisher)
    }

    @Test
    fun `验签失败 - POST 拒绝且不落 Redis 不解析`() {
        `when`(wxService.checkSignature("bad", "1700000000", "nonce-1")).thenReturn(false)

        assertThrows(ProblemException::class.java) {
            service.receive("space-uuid-1", "bad", "1700000000", "nonce-1", eventXml("subscribe"))
        }
        verifyDedupKeys(never())
        verifyNoInteractions(eventPublisher)
    }

    @Test
    fun `空间不存在 - 拒绝且不落 Redis`() {
        assertThrows(ProblemException::class.java) {
            service.receive("unknown-space", "sig", "1700000000", "nonce-1", eventXml("subscribe"))
        }
        verifyDedupKeys(never())
    }
}
