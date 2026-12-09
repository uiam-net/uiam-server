package net.uiam.protocol.oidc.dcr

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IRegistrationTokenService
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.protocol.oidc.config.OAuth2Properties
import tech.zhenbei.unilibs.rest.problem.ProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemException
import org.springframework.http.HttpStatus

/**
 * DCR 双轨信任模型单测（S091）：
 *
 * - IAT 轨：consumeForRegistration 成功后按令牌租户/令牌 scope 白名单注册，
 *   来源标注 dynamic、携带 tokenUuid 回溯；
 * - 开放轨：默认禁用；启用后强制公共客户端（none + 授权码 grants），
 *   scope 收紧到配置白名单，来源标注 dynamic-open；
 * - Codex E2E 验收路径 = 开放轨（rmcp DCR 请求不带任何凭证，见 plan Global Constraints）。
 */
class DcrRegistrationServiceTest {

    private val validator = DcrMetadataValidator()
    private val tokenService = mock(IRegistrationTokenService::class.java)
    private val adminService = mock(IApplicationAdminService::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)

    /** thenAnswer 捕获 createDynamicApplication 调用实参（Kotlin 非空参数下 captor 不可用） */
    private var lastCreateArgs: Array<out Any?>? = null

    @BeforeEach
    fun stubConsume() {
        `when`(tokenService.consumeRegistration(org.mockito.ArgumentMatchers.anyString())).thenReturn(true)
    }

    @BeforeEach
    fun stubAdminCapture() {
        `when`(
            adminService.createDynamicApplication(any<String>(), any<ApplicationCreateReq>(), any<String>(), anyOrNull<String>())
        ).thenAnswer { inv ->
            lastCreateArgs = inv.arguments
            val req = inv.getArgument(1, ApplicationCreateReq::class.java)
            ApplicationSecretResp(id = "0197-uuid", clientId = req.code, name = req.name, clientSecret = null)
        }
    }

    private fun service(configure: (OAuth2Properties) -> Unit = {}): DcrRegistrationService {
        val props = OAuth2Properties()
        configure(props)
        return DcrRegistrationService(validator, tokenService, adminService, tenantService, props)
    }

    private val metadata = DcrRegistrationReq(
        clientName = "Codex CLI",
        redirectUris = listOf("http://localhost:1455/callback/abc"),
        tokenEndpointAuthMethod = "none",
        scope = "openid profile email offline_access"
    )

    // ---------- IAT 轨 ----------

    @Test
    fun `IAT 轨按令牌租户注册并回溯令牌uuid`() {
        `when`(tokenService.peekForRegistration("rt-valid")).thenReturn(
            IRegistrationTokenService.RegistrationTokenConsume(42L, "0197-token-uuid", listOf("openid", "profile", "email", "offline_access"))
        )

        val resp = service().register(metadata, "rt-valid")

        assertEquals("dynamic", capturedSource())
        assertEquals("0197-token-uuid", capturedTokenUuid())
        assertEquals("42", capturedTenantId())
        assertEquals("openid profile email offline_access", resp.scope)
        assertTrue(resp.clientId.startsWith("dc-"), "动态 client_id 应有 dc- 前缀")
        assertNull(resp.clientSecret, "none 认证不应有 secret")
    }

    @Test
    fun `IAT 轨令牌服务异常原样上抛（端点转 401 invalid_token）`() {
        `when`(tokenService.peekForRegistration("rt-bad"))
            .thenThrow(ProblemException(ProblemCodes.UNAUTHORIZED, "注册令牌无效"))

        assertThrows<ProblemException> { service().register(metadata, "rt-bad") }
    }

    // ---------- 开放轨 ----------

    @Test
    fun `开放轨默认禁用 报 invalid_token 401`() {
        val ex = assertThrows<DcrMetadataException> { service().register(metadata, null) }
        assertEquals("invalid_token", ex.error)
        assertEquals(HttpStatus.UNAUTHORIZED, ex.status)
    }

    @Test
    fun `开放轨启用后强制公共客户端并收紧 scope`() {
        `when`(tenantService.getByCode("demo")).thenReturn(TenantResp(internalId = 7L, code = "demo"))

        // 携带机密客户端认证方式 + 未授权 scope 的请求：开放轨强制 none、scope 被收紧
        val confidentialRequest = metadata.copy(
            tokenEndpointAuthMethod = "client_secret_basic",
            scope = "openid profile"
        )
        val resp = service { props ->
            props.dcr.openRegistrationEnabled = true
            props.dcr.openRegistrationTenantCode = "demo"
            props.dcr.openRegistrationAllowedScopes = listOf("openid", "profile")
        }.register(confidentialRequest, null)

        assertEquals("dynamic-open", capturedSource())
        assertNull(capturedTokenUuid())
        val capturedReq = capturedAppReq()
        assertEquals("none", capturedReq.tokenEndpointAuthMethod)
        assertEquals(listOf("authorization_code", "refresh_token"), capturedReq.grantTypes)
        assertEquals(listOf("openid", "profile"), capturedReq.scopes)
        assertEquals("7", capturedTenantId())
        assertTrue(resp.redirectUris.contains("http://localhost:1455/callback/abc"))
    }

    @Test
    fun `开放轨租户不存在报 invalid_client_metadata`() {
        `when`(tenantService.getByCode("ghost")).thenReturn(null)

        val ex = assertThrows<DcrMetadataException> {
            service { props ->
                props.dcr.openRegistrationEnabled = true
                props.dcr.openRegistrationTenantCode = "ghost"
            }.register(metadata, null)
        }
        assertEquals("invalid_client_metadata", ex.error)
        assertEquals(HttpStatus.BAD_REQUEST, ex.status)
    }

    // ---------- 捕获辅助 ----------

    private fun capturedSource(): String = lastCreateArgs!![2] as String
    private fun capturedTokenUuid(): String? = lastCreateArgs!![3] as String?
    private fun capturedTenantId(): String = lastCreateArgs!![0] as String
    private fun capturedAppReq(): ApplicationCreateReq = lastCreateArgs!![1] as ApplicationCreateReq
}
