package net.uiam.authn.controller

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import kotlin.test.assertEquals
import org.mockito.Mockito.mock
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IApplicationKeyInternalService
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.impl.ApplicationSecretService
import net.uiam.authz.service.IRoleService
import net.uiam.core.context.UserContext
import net.uiam.protocol.header.service.Oauth2ProxyConfigGenerator
import net.uiam.protocol.oidc.config.OAuth2Properties
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * [OAuth2ManagementController] `GET /{id}/oauth2-proxy-config` 单元测试（final review Fix B）。
 *
 * 风格照 [AppTemplateControllerTest]：直接构造控制器、mock 协作对象、直接调用方法
 * （原生 Mockito，无 mockito-kotlin；权限注解不在此验证）。
 * 核心契约：
 * - HEADER 协议应用 → 委托 [Oauth2ProxyConfigGenerator]，issuer 取 `uiam.oauth2.issuer-url`
 *   （与 AuthorizationServerConfig 的 SAS issuer 同源），clientId 取应用注册值，
 *   client_secret/cookie_secret 为占位提示文本；
 * - 非 HEADER 协议 → `throwError` 业务异常，不触达生成器；
 * - 生成器 bean 缺失（`uiam.protocol.header.enabled=false` 关停）→ 业务异常（经 ObjectProvider
 *   容忍 off-switch，不破坏应用管理控制器启动）；
 * - 应用不可见/跨租户 → 复用 requireOwnedApplication 的既有拒绝语义。
 */
@Suppress("UNCHECKED_CAST")
class OAuth2ManagementControllerOauth2ProxyConfigTest {

    private val applicationAdminService = mock(IApplicationAdminService::class.java)
    private val applicationStore = mock(ApplicationRepository::class.java)
    private val generatorProvider =
        mock(ObjectProvider::class.java) as ObjectProvider<Oauth2ProxyConfigGenerator>

    private val controller = OAuth2ManagementController(
        applicationAdminService = applicationAdminService,
        applicationKeyService = mock(IApplicationKeyService::class.java),
        internalService = mock(IApplicationKeyInternalService::class.java),
        roleService = mock(IRoleService::class.java),
        applicationSecretService = mock(ApplicationSecretService::class.java),
        applicationStore = applicationStore,
        oauth2Properties = OAuth2Properties(issuerUrl = ISSUER),
        oauth2ProxyConfigGeneratorProvider = generatorProvider
    )

    private fun appResp(internalTenantId: Long? = 10L): ApplicationResp = ApplicationResp(
        id = APP_UUID,
        internalId = 42L,
        code = "jenkins-ab12cd34",
        name = "Jenkins",
        description = null,
        appType = "WEB",
        protocol = "HEADER",
        clientId = "jenkins-ab12cd34",
        internalTenantId = internalTenantId,
        redirectUris = listOf("https://jenkins.example.com/securityRealm/finishLogin"),
        grantTypes = listOf("authorization_code"),
        scopes = listOf("openid", "profile", "email"),
        tokenEndpointAuthMethod = "client_secret_basic",
        status = "ACTIVE",
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null,
        approvalNotes = null,
        createdAt = OffsetDateTime.parse("2026-09-08T00:00:00Z"),
        updatedAt = OffsetDateTime.parse("2026-09-08T00:00:00Z")
    )

    private fun appEntity(protocol: String): ApplicationEntity = ApplicationEntity(
        id = 42L,
        uuid = APP_UUID,
        tenantId = 10L,
        clientId = "jenkins-ab12cd34",
        protocol = protocol
    )

    private fun stubHeaderApp() {
        `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp())
        `when`(applicationStore.findAppByUuidOrId(APP_UUID)).thenReturn(appEntity(protocol = "HEADER"))
        `when`(generatorProvider.ifAvailable).thenReturn(Oauth2ProxyConfigGenerator())
    }

    @Test
    fun `oauth2ProxyConfig delegates to generator with sas issuer and app client id`() {
        UserContext.set(UserContext(tenantId = 10L))
        stubHeaderApp()

        val config = controller.oauth2ProxyConfig(APP_UUID)

        assertTrue(config.contains("oidc_issuer_url: \"$ISSUER\""), "issuer 必须取 uiam.oauth2.issuer-url（与 SAS 同源）; config=$config")
        assertTrue(config.contains("client_id: \"jenkins-ab12cd34\""), "client_id 取应用注册值; config=$config")
        assertTrue(
            config.contains("client_secret: \"<粘贴创建应用时保存的 client_secret>\""),
            "client_secret 为占位提示（明文仅创建/轮换时返回一次，这里拿不到）"
        )
        assertTrue(
            config.contains("cookie_secret: \"<openssl rand -base64 32 生成>\""),
            "cookie_secret 为部署侧生成提示"
        )
    }

    @Test
    fun `oauth2ProxyConfig throws business exception when protocol is not header`() {
        UserContext.set(UserContext(tenantId = 10L))
        `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp())
        `when`(applicationStore.findAppByUuidOrId(APP_UUID)).thenReturn(appEntity(protocol = "OIDC"))

        val ex = assertThrows<ProblemException> { controller.oauth2ProxyConfig(APP_UUID) }

        assertTrue(
            ex.message!!.contains("仅 HEADER 协议应用支持 oauth2-proxy 配置生成"),
            "message=${ex.message}"
        )
        verifyNoInteractions(generatorProvider)
    }

    @Test
    fun `oauth2ProxyConfig throws business exception when generator bean absent`() {
        // uiam.protocol.header.enabled=false：生成器 bean 关停（ObjectProvider 容忍缺失，
        // 不应破坏应用管理控制器的启动），调用时显式业务异常
        UserContext.set(UserContext(tenantId = 10L))
        `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp())
        `when`(applicationStore.findAppByUuidOrId(APP_UUID)).thenReturn(appEntity(protocol = "HEADER"))
        `when`(generatorProvider.ifAvailable).thenReturn(null)

        val ex = assertThrows<ProblemException> { controller.oauth2ProxyConfig(APP_UUID) }

        assertTrue(ex.message!!.contains("Header 协议未启用"), "message=${ex.message}")
    }

    @Test
    fun `oauth2ProxyConfig rejects application outside caller tenant`() {
        UserContext.set(UserContext(tenantId = 10L))
        `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp(internalTenantId = 99L))

        val ex = assertThrows<ProblemException> { controller.oauth2ProxyConfig(APP_UUID) }

        assertEquals("client_not_found", ex.code, "跨租户应用按不存在拒绝（404 problem+json），不得落入 500")
        verifyNoInteractions(generatorProvider)
    }

    private companion object {
        private const val APP_UUID = "app-uuid"
        private const val ISSUER = "https://idp.example.com"
    }
}
