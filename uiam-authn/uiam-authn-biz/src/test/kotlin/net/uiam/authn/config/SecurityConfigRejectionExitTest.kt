package net.uiam.authn.config

import jakarta.servlet.Filter
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
import org.springframework.context.annotation.AnnotationConfigApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.HttpHeaders
import org.springframework.mock.web.MockFilterChain
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.access.AccessDeniedException
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.ModelAndView
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 默认安全链的拒绝出口走统一错误出口（R12b）。
 *
 * Spring Security 自带的出口只写状态码、响应体为空：未登录 401 与无权限 403 调用方都拿不到
 * 业务码，与控制器内同类拒绝（401 unauthorized / 403 forbidden problem+json）不是一个形状。
 * 用真实 [SecurityConfig] 组装默认过滤链，验证两类拒绝都交给 MVC 异常解析器
 * （真实应用里即 `handlerExceptionResolver` → 统一出口）。依赖装配复用
 * SecurityConfigSocialBindEndpointsTest.TestConfig，真实过滤链逻辑零复制。
 */
class SecurityConfigRejectionExitTest {

    private lateinit var context: AnnotationConfigApplicationContext
    private lateinit var securityFilterChain: Filter

    @BeforeEach
    fun setUp() {
        context = AnnotationConfigApplicationContext(
            SecurityConfigSocialBindEndpointsTest.TestConfig::class.java,
            ResolverConfig::class.java,
            SecurityConfig::class.java,
        )
        securityFilterChain = context.getBean("springSecurityFilterChain", Filter::class.java)
    }

    @AfterEach
    fun tearDown() {
        context.close()
        SecurityContextHolder.clearContext()
    }

    private fun get(path: String, bearer: String? = null): MockHttpServletResponse {
        val request = MockHttpServletRequest("GET", path)
        if (bearer != null) {
            request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer $bearer")
        }
        val response = MockHttpServletResponse()
        securityFilterChain.doFilter(request, response, MockFilterChain())
        return response
    }

    @Test
    fun `anonymous request leaves as unauthorized through the unified exit`() {
        val response = get("/v1/connectors/identities")

        assertEquals(401, response.status)
        assertEquals("""{"code":"unauthorized"}""", response.contentAsString)
        assertEquals("Bearer", response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
    }

    @Test
    fun `authenticated request without permission leaves through the unified exit`() {
        // 普通成员的 JWT：不带任何管理角色，过不了 /admv1/** 的授权规则
        val jwt = Jwt.withTokenValue("t").header("alg", "none").subject("u-1")
            .claim("user_id", 7).claim("tenant_id", 3).build()
        `when`(context.getBean(JwtDecoder::class.java).decode(any())).thenReturn(jwt)

        val response = get("/admv1/roles", bearer = "t")

        assertEquals(403, response.status)
        assertEquals("""{"code":"access_denied"}""", response.contentAsString)
    }

    /**
     * 站位 MVC 解析器：把出口交来的异常原样记进响应体。
     * 真实应用里这个位置是 WebMvc 的 `handlerExceptionResolver`（统一出口）。
     */
    @Configuration
    open class ResolverConfig {

        @Bean("handlerExceptionResolver")
        open fun handlerExceptionResolver(): HandlerExceptionResolver = HandlerExceptionResolver { _, response, _, ex ->
            when (ex) {
                is AccessDeniedException -> {
                    response.status = 403
                    response.contentType = "application/json"
                    response.characterEncoding = "UTF-8"
                    response.writer.write("""{"code":"access_denied"}""")
                }
                is ProblemException -> {
                    response.status = 401
                    response.contentType = "application/json"
                    response.characterEncoding = "UTF-8"
                    response.writer.write("""{"code":"${ex.code}"}""")
                }
                else -> error("出口交来了意料之外的异常: ${ex.javaClass.name}")
            }
            ModelAndView()
        }
    }
}
