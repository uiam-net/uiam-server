package net.uiam.authn.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import net.uiam.authn.domain.req.ApplicationRolesReq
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
 * [OAuth2ManagementController.replaceApplicationRoles] 的服务账号缺失契约（R18 控制器裸异常换接）。
 *
 * 非 SERVICE 应用（无 Service Account）替换角色 → `operation_not_allowed`（400 problem+json）；
 * SERVICE 应用正常放行到角色服务（成功路径不变）。回归保护：此前抛裸 IllegalArgumentException，
 * 统一错误出口无映射，落入 500 `internal`。构造风格照 [OAuth2ManagementControllerNotFoundTest]。
 */
@Suppress("UNCHECKED_CAST")
@DisplayName("OAuth2ManagementController - 应用无服务账号")
class OAuth2ManagementControllerOperationNotAllowedTest {

    private val applicationAdminService = mock(IApplicationAdminService::class.java)
    private val roleService = mock(IRoleService::class.java)

    private val controller = OAuth2ManagementController(
        applicationAdminService = applicationAdminService,
        applicationKeyService = mock(IApplicationKeyService::class.java),
        internalService = mock(IApplicationKeyInternalService::class.java),
        roleService = roleService,
        applicationSecretService = mock(ApplicationSecretService::class.java),
        applicationStore = mock(ApplicationRepository::class.java),
        oauth2Properties = OAuth2Properties(issuerUrl = ISSUER),
        oauth2ProxyConfigGeneratorProvider =
            mock(ObjectProvider::class.java) as ObjectProvider<Oauth2ProxyConfigGenerator>
    )

    @BeforeEach
    fun loginAsTenantAdmin() {
        UserContext.set(UserContext(tenantId = CALLER_TENANT_ID, userId = OPERATOR_ID))
    }

    @AfterEach
    fun cleanup() {
        UserContext.clear()
    }

    @Test
    fun `应用没有服务账号时以 operation_not_allowed 拒绝`() {
        `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp())
        `when`(applicationAdminService.findServiceAccountMembershipId(APP_UUID)).thenReturn(null)

        val ex = assertThrows<ProblemException> {
            controller.replaceApplicationRoles(APP_UUID, ApplicationRolesReq(roleIds = listOf("role-1")))
        }
        assertEquals("operation_not_allowed", ex.code)
    }

    @Test
    fun `有服务账号的应用正常放行到角色服务`() {
        `when`(applicationAdminService.getApplication(APP_UUID)).thenReturn(appResp())
        `when`(applicationAdminService.findServiceAccountMembershipId(APP_UUID)).thenReturn(SA_MEMBERSHIP_ID)
        `when`(roleService.getRolesByUser(SA_MEMBERSHIP_ID)).thenReturn(emptyList())

        controller.replaceApplicationRoles(APP_UUID, ApplicationRolesReq(roleIds = listOf("role-1")))

        verify(roleService).replaceMachineRoles(SA_MEMBERSHIP_ID, listOf("role-1"), OPERATOR_ID)
    }

    private fun appResp(): net.uiam.authn.domain.resp.ApplicationResp =
        net.uiam.authn.domain.resp.ApplicationResp(
            id = APP_UUID,
            internalId = 42L,
            code = "jenkins-ab12cd34",
            name = "Jenkins",
            description = null,
            appType = "WEB",
            protocol = "OIDC",
            clientId = "jenkins-ab12cd34",
            internalTenantId = CALLER_TENANT_ID,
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
        private const val APP_UUID = "app-uuid"
        private const val ISSUER = "https://idp.example.com"
        private const val CALLER_TENANT_ID = 10L
        private const val OPERATOR_ID = 7L
        private const val SA_MEMBERSHIP_ID = 42L
    }
}
