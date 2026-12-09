package net.uiam.authn.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IApplicationKeyInternalService
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.impl.ApplicationKeyRotationService
import net.uiam.core.context.UserContext
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime
import kotlin.test.assertEquals

/**
 * [ApplicationKeyController] 应用不可见时的拒绝契约（R14，独立审查补遗）。
 *
 * 与 [OAuth2ManagementController] 同路由前缀 `/admv1/applications/{id}`：应用不存在、或不属于
 * 调用方租户时一律抛 `ProblemException(client_not_found)`（统一错误出口 → 404 problem+json），
 * 且两种情况对外**不可区分**。覆盖 resolveAppInternalId 的全部调用面：密钥列表 / 当前激活密钥 / 手动轮换。
 *
 * 回归保护：此前抛裸 `IllegalArgumentException`，统一错误出口无映射，落入 500 `internal`。
 */
@DisplayName("ApplicationKeyController - 应用不存在 / 跨租户不可见")
class ApplicationKeyControllerNotFoundTest {

    private val applicationAdminService = mock(IApplicationAdminService::class.java)
    private val applicationKeyService = mock(IApplicationKeyService::class.java)

    private val controller = ApplicationKeyController(
        applicationAdminService = applicationAdminService,
        applicationKeyService = applicationKeyService,
        internalService = mock(IApplicationKeyInternalService::class.java),
        keyRotationService = mock(ApplicationKeyRotationService::class.java)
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

    /** 断言调用以 `client_not_found` 业务异常结束，并返回该异常。 */
    private fun assertClientNotFound(executable: () -> Unit): ProblemException {
        val ex = assertThrows<ProblemException>(executable)
        assertEquals("client_not_found", ex.code)
        return ex
    }

    @Test
    fun `本租户应用正常放行到密钥服务`() {
        `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp())

        controller.getApplicationKeys(APP_UUID)

        verify(applicationKeyService).findVisibleKeys(42L)
    }

    @Nested
    @DisplayName("应用不存在")
    inner class Missing {

        @Test
        fun `getApplicationKeys`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(null)

            assertClientNotFound { controller.getApplicationKeys(APP_UUID) }
        }

        @Test
        fun `getActiveKey`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(null)

            assertClientNotFound { controller.getActiveKey(APP_UUID) }
        }

        @Test
        fun `rotateKey`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(null)

            assertClientNotFound { controller.rotateKey(APP_UUID) }
        }
    }

    @Nested
    @DisplayName("应用属于其他租户")
    inner class Foreign {

        @Test
        fun `getApplicationKeys 对外与不存在不可区分`() {
            `when`(applicationAdminService.getApplication(APP_UUID))
                .thenReturn(null, appResp(internalTenantId = OTHER_TENANT_ID))

            val missing = assertClientNotFound { controller.getApplicationKeys(APP_UUID) }
            val foreign = assertClientNotFound { controller.getApplicationKeys(APP_UUID) }

            assertEquals(missing.detail, foreign.detail, "跨租户应用的存在性不得通过错误详情泄露")
        }

        @Test
        fun `getActiveKey`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp(internalTenantId = OTHER_TENANT_ID))

            assertClientNotFound { controller.getActiveKey(APP_UUID) }
        }

        @Test
        fun `rotateKey`() {
            `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp(internalTenantId = OTHER_TENANT_ID))

            assertClientNotFound { controller.rotateKey(APP_UUID) }
        }
    }

    private companion object {
        private const val APP_UUID = "app-uuid"
        private const val CALLER_TENANT_ID = 10L
        private const val OTHER_TENANT_ID = 99L
    }
}
