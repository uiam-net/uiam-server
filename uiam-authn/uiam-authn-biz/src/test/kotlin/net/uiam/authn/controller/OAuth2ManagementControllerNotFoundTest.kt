package net.uiam.authn.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import net.uiam.authn.domain.req.ApplicationUpdateReq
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
import kotlin.test.assertEquals

/**
 * [OAuth2ManagementController] 应用不可见时的拒绝契约（R14）。
 *
 * 应用不存在、或不属于调用方租户时，一律抛 `ProblemException(client_not_found)`
 * （统一错误出口 → 404 problem+json），且两种情况对外**不可区分**（不泄露他租户应用是否存在）。
 * 覆盖 requireOwnedApplication 的全部调用面：详情 / 更新 / 重置密钥 / 删除。
 *
 * 回归保护：此前抛裸 `IllegalArgumentException`，统一错误出口无映射，落入 500 `internal`。
 * 风格照 [OAuth2ManagementControllerOauth2ProxyConfigTest]：直接构造控制器、mock 协作对象。
 */
@Suppress("UNCHECKED_CAST")
@DisplayName("OAuth2ManagementController - 应用不存在 / 跨租户不可见")
class OAuth2ManagementControllerNotFoundTest {

    private val applicationAdminService = mock(IApplicationAdminService::class.java)

    private val controller = OAuth2ManagementController(
        applicationAdminService = applicationAdminService,
        applicationKeyService = mock(IApplicationKeyService::class.java),
        internalService = mock(IApplicationKeyInternalService::class.java),
        roleService = mock(IRoleService::class.java),
        applicationSecretService = mock(ApplicationSecretService::class.java),
        applicationStore = mock(ApplicationRepository::class.java),
        oauth2Properties = OAuth2Properties(issuerUrl = ISSUER),
        oauth2ProxyConfigGeneratorProvider =
            mock(ObjectProvider::class.java) as ObjectProvider<Oauth2ProxyConfigGenerator>
    )

    @BeforeEach
    fun loginAsTenantAdmin() {
        UserContext.set(UserContext(tenantId = CALLER_TENANT_ID))
    }

    @AfterEach
    fun cleanup() {
        UserContext.clear()
    }

    private fun appResp(internalTenantId: Long? = CALLER_TENANT_ID): ApplicationResp = ApplicationResp(
        id = APP_UUID,
        internalId = 42L,
        code = "jenkins-ab12cd34",
        name = "Jenkins",
        description = null,
        appType = "WEB",
        protocol = "OIDC",
        clientId = "jenkins-ab12cd34",
        internalTenantId = internalTenantId,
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

    private fun updateReq() = ApplicationUpdateReq(
        name = "Jenkins",
        description = null,
        appType = "WEB",
        redirectUris = emptyList(),
        grantTypes = emptyList(),
        scopes = emptyList(),
        tokenEndpointAuthMethod = "client_secret_basic",
        isDefaultLogin = null,
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null
    )

    /** 断言调用以 `client_not_found` 业务异常结束，并返回该异常。 */
    private fun assertClientNotFound(executable: () -> Unit): ProblemException {
        val ex = assertThrows<ProblemException>(executable)
        assertEquals("client_not_found", ex.code)
        return ex
    }

    @Nested
    @DisplayName("应用不存在")
    inner class Missing {

        @Test
        fun `getApplication`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(null)

            assertClientNotFound { controller.getApplication(APP_UUID) }
        }

        @Test
        fun `updateApplication`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp())
            `when`(applicationAdminService.updateApplication(APP_UUID, updateReq())).thenReturn(null)

            assertClientNotFound { controller.updateApplication(APP_UUID, updateReq()) }
        }

        @Test
        fun `resetSecret`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp())
            `when`(applicationAdminService.resetSecret(APP_UUID)).thenReturn(null)

            assertClientNotFound { controller.resetSecret(APP_UUID) }
        }

        @Test
        fun `deleteApplication`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp())
            `when`(applicationAdminService.deleteApplication(APP_UUID)).thenReturn(false)

            assertClientNotFound { controller.deleteApplication(APP_UUID) }
        }
    }

    @Nested
    @DisplayName("应用属于其他租户")
    inner class Foreign {

        @Test
        fun `getApplication 对外与不存在不可区分`() {
            `when`(applicationAdminService.getApplication(APP_UUID))
                .thenReturn(null, appResp(internalTenantId = OTHER_TENANT_ID))

            val missing = assertClientNotFound { controller.getApplication(APP_UUID) }
            val foreign = assertClientNotFound { controller.getApplication(APP_UUID) }

            assertEquals(missing.detail, foreign.detail, "跨租户应用的存在性不得通过错误详情泄露")
        }

        @Test
        fun `updateApplication`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp(internalTenantId = OTHER_TENANT_ID))

            assertClientNotFound { controller.updateApplication(APP_UUID, updateReq()) }
        }

        @Test
        fun `resetSecret`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp(internalTenantId = OTHER_TENANT_ID))

            assertClientNotFound { controller.resetSecret(APP_UUID) }
        }

        @Test
        fun `deleteApplication`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp(internalTenantId = OTHER_TENANT_ID))

            assertClientNotFound { controller.deleteApplication(APP_UUID) }
        }
    }

    private companion object {
        private const val APP_UUID = "app-uuid"
        private const val ISSUER = "https://idp.example.com"
        private const val CALLER_TENANT_ID = 10L
        private const val OTHER_TENANT_ID = 99L
    }
}
