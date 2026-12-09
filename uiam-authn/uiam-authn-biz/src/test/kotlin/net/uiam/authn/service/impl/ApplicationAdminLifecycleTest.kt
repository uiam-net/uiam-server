package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.InOrder
import org.mockito.Mockito
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.event.ApplicationStatusChangedEvent
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IOAuth2TokenService
import net.uiam.authn.service.ISubjectTokenRevocationService
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService

/**
 * [ApplicationAdminServiceImpl] 停用/恢复/吊销全部 token 生命周期测试
 * （integration-scenarios 024/036）。
 *
 * 核心契约：
 * - 停用先断流（吊销全部 token）再置状态，不给"停用前的窗口"留机会；
 * - 停用/恢复发布 [ApplicationStatusChangedEvent]（webhook → application.suspended/activated）；
 * - 裁剪部署（撤销服务缺失）时停用仍生效，只跳过断流。
 */
class ApplicationAdminLifecycleTest {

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
    }

    private fun app(status: Int = 1): ApplicationEntity =
        ApplicationEntity(id = 42L, uuid = "app-uuid", tenantId = 1L, clientId = "demoapp", status = status)

    @Test
    fun `toResp exposes entity protocol on admin ApplicationResp (U1 contract)`() {
        `when`(applicationStore.findAppByUuidOrId("app-uuid"))
            .thenReturn(app().also { it.protocol = "SAML" })

        val resp = service.getApplication("app-uuid")

        assertNotNull(resp)
        assertEquals("SAML", resp!!.protocol, "管理端应用 Resp 须回显应用协议（U1 user-app completion Task 1）")
    }

    @Test
    fun `suspendApplication revokes tokens before flipping status and publishes suspended event`() {
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(app(status = 1))
        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: app())).thenReturn(1)
        `when`(revocationService.revokeClientTokens("42")).thenReturn(3)

        val resp = service.suspendApplication("app-uuid")

        assertNotNull(resp)
        assertEquals("SUSPENDED", resp!!.status)
        // 断流必须发生在置状态之前
        val order = Mockito.inOrder(revocationService, applicationStore)
        order.verify(revocationService).revokeClientTokens("42")
        order.verify(applicationStore).updateApp(any(ApplicationEntity::class.java) ?: app())

        val captor = ArgumentCaptor.forClass(ApplicationStatusChangedEvent::class.java)
        verify(eventPublisher).publishEvent(captor.capture() ?: dummyEvent)
        val event = captor.value!!
        assertEquals(0, event.toStatus)
        assertEquals(1, event.fromStatus)
        assertEquals("demoapp", event.clientId)
    }

    @Test
    fun `activateApplication flips status without touching tokens`() {
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(app(status = 0))
        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: app())).thenReturn(1)

        val resp = service.activateApplication("app-uuid")

        assertNotNull(resp)
        assertEquals("ACTIVE", resp!!.status)
        verify(revocationService, never()).revokeClientTokens(any(String::class.java) ?: "")
        val captor = ArgumentCaptor.forClass(ApplicationStatusChangedEvent::class.java)
        verify(eventPublisher).publishEvent(captor.capture() ?: dummyEvent)
        assertEquals(1, captor.value!!.toStatus)
    }

    @Test
    fun `revokeAllTokens delegates to revocation service`() {
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(app())
        `when`(revocationService.revokeClientTokens("42")).thenReturn(5)

        assertEquals(5, service.revokeAllTokens("app-uuid"))
        verify(revocationService).revokeClientTokens("42")
    }

    @Test
    fun `suspend with missing application returns null without revocation`() {
        `when`(applicationStore.findAppByUuidOrId("nope")).thenReturn(null)

        assertNull(service.suspendApplication("nope"))
        verify(revocationService, never()).revokeClientTokens(any(String::class.java) ?: "")
        verify(eventPublisher, never()).publishEvent(any(Any::class.java) ?: dummyEvent)
    }

    @Test
    fun `suspend still succeeds when revocation fails`() {
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(app(status = 1))
        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: app())).thenReturn(1)
        `when`(revocationService.revokeClientTokens("42")).thenThrow(RuntimeException("redis down"))

        val resp = service.suspendApplication("app-uuid")

        assertNotNull(resp, "断流失败不阻断停用——状态守卫与 401 兜底")
        assertEquals("SUSPENDED", resp!!.status)
    }

    private val dummyEvent = ApplicationStatusChangedEvent(
        applicationId = -1L, applicationUuid = null, clientId = null,
        tenantId = 0L, tenantCode = null, fromStatus = -1, toStatus = -1
    )
}
