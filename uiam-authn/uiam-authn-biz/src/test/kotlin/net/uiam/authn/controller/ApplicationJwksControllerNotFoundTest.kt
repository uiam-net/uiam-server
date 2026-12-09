package net.uiam.authn.controller

import jakarta.servlet.http.HttpServletResponse
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.service.IApplicationKeyInternalService
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.IApplicationService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime
import kotlin.test.assertEquals

/**
 * [ApplicationJwksController] 公钥端点的资源缺失契约（R18 控制器裸异常换接）。
 *
 * 应用不存在 → `client_not_found`（404 problem+json）；appId + kid 查不到密钥 →
 * `resource_not_found`（404）。回归保护：此前抛裸 IllegalArgumentException，
 * 统一错误出口无映射，落入 500 `internal`。
 *
 * 注意：JWKS 端点是资源服务器/浏览器公钥面，按 uuid 或 code 解析应用、无租户过滤，
 * 本测试只固定错误契约，不改任何成功路径行为。
 */
@DisplayName("ApplicationJwksController - 应用/密钥不存在")
class ApplicationJwksControllerNotFoundTest {

    private val applicationService = mock(IApplicationService::class.java)
    private val internalService = mock(IApplicationKeyInternalService::class.java)
    private val response = mock(HttpServletResponse::class.java)

    private val controller = ApplicationJwksController(
        applicationKeyService = mock(IApplicationKeyService::class.java),
        internalService = internalService,
        applicationService = applicationService
    )

    @Test
    fun `jwks 列表在应用不存在时以 client_not_found 拒绝`() {
        `when`(applicationService.getById(APP_ID)).thenReturn(null)
        `when`(applicationService.getByCode(APP_ID)).thenReturn(null)

        val ex = assertThrows<ProblemException> { controller.getJwks(APP_ID, response) }
        assertEquals("client_not_found", ex.code)
    }

    @Test
    fun `单个 jwk 在应用不存在时以 client_not_found 拒绝`() {
        `when`(applicationService.getById(APP_ID)).thenReturn(null)
        `when`(applicationService.getByCode(APP_ID)).thenReturn(null)

        val ex = assertThrows<ProblemException> { controller.getJwk(APP_ID, KID, response) }
        assertEquals("client_not_found", ex.code)
    }

    @Test
    fun `单个 jwk 在 kid 查不到时以 resource_not_found 拒绝`() {
        `when`(applicationService.getById(APP_ID)).thenReturn(appResp())
        `when`(internalService.findByAppIdAndKid(42L, KID)).thenReturn(null)

        val ex = assertThrows<ProblemException> { controller.getJwk(APP_ID, KID, response) }
        assertEquals("resource_not_found", ex.code)
    }

    private fun appResp(): net.uiam.authn.domain.resp.ApplicationResp =
        net.uiam.authn.domain.resp.ApplicationResp(
            id = APP_ID,
            internalId = 42L,
            code = "jenkins-ab12cd34",
            name = "Jenkins",
            description = null,
            appType = "WEB",
            protocol = "OIDC",
            clientId = "jenkins-ab12cd34",
            internalTenantId = 10L,
            redirectUris = listOf("https://jenkins.example.com/finishLogin"),
            grantTypes = listOf("authorization_code"),
            scopes = listOf("openid"),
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

    private companion object {
        private const val APP_ID = "app-uuid"
        private const val KID = "kid-1"
    }
}
