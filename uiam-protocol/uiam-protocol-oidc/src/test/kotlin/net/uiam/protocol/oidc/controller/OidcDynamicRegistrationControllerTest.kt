package net.uiam.protocol.oidc.controller

import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.eq
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.MediaType
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter
import tools.jackson.databind.PropertyNamingStrategies
import tools.jackson.databind.json.JsonMapper
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup
import net.uiam.audit.service.IAuditLogService
import net.uiam.protocol.oidc.dcr.DcrMetadataException
import net.uiam.protocol.oidc.dcr.DcrRateLimiter
import net.uiam.protocol.oidc.dcr.DcrRegistrationService
import net.uiam.protocol.oidc.dcr.DcrClientRegistrationResp
import tech.zhenbei.unilibs.rest.problem.ProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemException
import org.springframework.http.HttpStatus

/**
 * DCR 端点 HTTP 契约单测（S091）：RFC 7591 §3.2.2 错误体形状（error/error_description）、
 * 401（invalid_token）与 400（invalid_client_metadata）分流、IAT 从 Authorization 头提取。
 */
class OidcDynamicRegistrationControllerTest {

    private val registrationService = mock(DcrRegistrationService::class.java)
    private val rateLimiter = mock(DcrRateLimiter::class.java)
    private val auditServiceProvider = mock(ObjectProvider::class.java) as ObjectProvider<IAuditLogService>

    private lateinit var mockMvc: MockMvc

    @BeforeEach
    fun setUp() {
        `when`(auditServiceProvider.getIfAvailable()).thenReturn(null)
        val controller = OidcDynamicRegistrationController(registrationService, rateLimiter, auditServiceProvider)
        // 与生产一致的 SNAKE_CASE mapper（wire 契约断言按 snake 键，见 HostedLoginOptionsControllerTest 终审 F-1）
        val snakeMapper = JsonMapper.builder()
            .findAndAddModules()
            .propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
            .build()
        mockMvc = standaloneSetup(controller)
            .setMessageConverters(JacksonJsonHttpMessageConverter(snakeMapper))
            .build()
    }

    private val successResp = DcrClientRegistrationResp(
        clientId = "dc-abc123",
        clientIdIssuedAt = 1758000000,
        tokenEndpointAuthMethod = "none",
        scope = "openid profile"
    )

    @Test
    fun `携带 rt- Bearer 注册成功返回 200 与 client_id`() {
        `when`(registrationService.register(any(), eq("rt-valid"))).thenReturn(successResp)

        mockMvc.perform(
            post("/oidc/register")
                .header("Authorization", "Bearer rt-valid")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"client_name":"Codex","redirect_uris":["http://localhost:1455/cb"],"token_endpoint_auth_method":"none","scope":"openid profile"}""")
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.client_id").value("dc-abc123"))
            .andExpect(jsonPath("$.client_id_issued_at").value(1758000000))
    }

    @Test
    fun `服务层元数据异常转 RFC 错误体`() {
        `when`(registrationService.register(any(), anyOrNull()))
            .thenThrow(DcrMetadataException("invalid_redirect_uri", "redirect_uri 仅允许 https 或 http 回环", HttpStatus.BAD_REQUEST))

        mockMvc.perform(
            post("/oidc/register").contentType(MediaType.APPLICATION_JSON)
                .content("""{"redirect_uris":["http://evil.example.com/cb"]}""")
        )
            .andExpect(status().isBadRequest)
            .andExpect(content().contentType(MediaType.APPLICATION_JSON))
            .andExpect(jsonPath("$.error").value("invalid_redirect_uri"))
            .andExpect(jsonPath("$.error_description").exists())
    }

    @Test
    fun `开放轨禁用转 401 invalid_token`() {
        `when`(registrationService.register(any(), anyOrNull()))
            .thenThrow(DcrMetadataException("invalid_token", "本部署未开放动态注册", HttpStatus.UNAUTHORIZED))

        mockMvc.perform(
            post("/oidc/register").contentType(MediaType.APPLICATION_JSON).content("{}")
        )
            .andExpect(status().isUnauthorized)
            .andExpect(jsonPath("$.error").value("invalid_token"))
    }

    @Test
    fun `令牌服务业务异常转 401 invalid_token（401 语义不跟随 unilibs 全局形状）`() {
        `when`(registrationService.register(any(), eq("rt-expired")))
            .thenThrow(ProblemException(ProblemCodes.UNAUTHORIZED, "注册令牌已过期"))

        mockMvc.perform(
            post("/oidc/register").header("Authorization", "Bearer rt-expired")
                .contentType(MediaType.APPLICATION_JSON).content("{}")
        )
            .andExpect(status().isUnauthorized)
            .andExpect(jsonPath("$.error").value("invalid_token"))
            .andExpect(jsonPath("$.error_description").value("注册令牌已过期"))
    }

    @Test
    fun `限流异常转 429`() {
        `when`(rateLimiter.checkRegister(any()))
            .thenThrow(DcrMetadataException("rate_limited", "注册请求过于频繁", HttpStatus.TOO_MANY_REQUESTS))

        mockMvc.perform(
            post("/oidc/register").contentType(MediaType.APPLICATION_JSON).content("{}")
        )
            .andExpect(status().isTooManyRequests)
            .andExpect(jsonPath("$.error").value("rate_limited"))
    }

    @Test
    fun `请求体非合法 JSON 转 400 invalid_client_metadata`() {
        mockMvc.perform(
            post("/oidc/register").contentType(MediaType.APPLICATION_JSON).content("not-json{")
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_client_metadata"))
    }
}
