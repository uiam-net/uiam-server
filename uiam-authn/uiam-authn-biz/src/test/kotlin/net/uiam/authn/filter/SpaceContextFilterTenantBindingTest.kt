package net.uiam.authn.filter

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertDoesNotThrow
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.mockito.Mockito.verify as mockitoVerify
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.core.context.SecurityContextImpl
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.web.method.HandlerMethod
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.ModelAndView
import net.uiam.core.context.RequestContext
import net.uiam.core.context.UserContext
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.exception.TenantMismatchException
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.user.ISpaceService
import java.time.Instant
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

/**
 * [SpaceContextFilter] 的 tenant 绑定测试（P0 方案 S4）。
 *
 * 验证核心安全契约：**JWT tenant_id 是唯一可信源**，请求声明的 tenant
 * （X-Tenant-Id header / 解析出的 space.tenantId）必须与之一致，否则抛
 * TenantMismatchException。
 *
 * 这是修复"用租户 A 的 token 访问租户 B"漏洞的关键回归保护。
 *
 * R15：本过滤器先于 DispatcherServlet，异常到不了 @RestControllerAdvice——租户不匹配时
 * 须委托 MVC 异常解析器出 403 problem+json 并落 SECURITY 审计（见 [MismatchDelegatedToMvcResolver]）；
 * 解析器缺席或未接管时仍原样上抛，绝不继续过滤链。
 *
 * 注意：filter 的 finally 会 clear RequestContext/UserContext（这是生产正确行为），
 * 所以验证上下文的断言必须放在 [FilterChain.doFilter] 回调内部（在 clear 之前）。
 *
 * @author UIAM Team
 */
@Suppress("UNCHECKED_CAST")
@DisplayName("SpaceContextFilter - tenant 绑定")
class SpaceContextFilterTenantBindingTest {

    companion object {
        // looksLikeUuid 要求 contains("-") && length >= 32，用真实 UUIDv7 形态
        private const val TEST_SPACE_UUID = "01923f8e-1a2b-7c3d-8e4f-5a6b7c8d9e0f"
        private const val TENANT_A_UUID = "01923f8e-1a2b-7c3d-8e4f-5a6b7c8da001"
        private const val TENANT_B_UUID = "01923f8e-1a2b-7c3d-8e4f-5a6b7c8db002"
    }

    private val subdomainTenantResolver: SubdomainTenantResolver = Mockito.mock(SubdomainTenantResolver::class.java)
    private val spaceService: ISpaceService = Mockito.mock(ISpaceService::class.java)
    private val tenantService: ITenantService = Mockito.mock(ITenantService::class.java)
    private val resolver: HandlerExceptionResolver = Mockito.mock(HandlerExceptionResolver::class.java)
    private val resolverProvider: ObjectProvider<HandlerExceptionResolver> =
        Mockito.mock(ObjectProvider::class.java) as ObjectProvider<HandlerExceptionResolver>
    private val filter = SpaceContextFilter(subdomainTenantResolver, spaceService, tenantService, resolverProvider)

    private val request: HttpServletRequest = Mockito.mock(HttpServletRequest::class.java)
    private val response: HttpServletResponse = Mockito.mock(HttpServletResponse::class.java)

    @BeforeEach
    fun resetContexts() {
        RequestContext.clear()
        UserContext.clear()
        SecurityContextHolder.clearContext()
        `when`(subdomainTenantResolver.resolveSpaceFromHost(Mockito.anyString())).thenReturn(null)
        // 默认无 MVC 解析器可用（等价于容器装配缺失）：过滤器须保持"原样上抛"
        `when`(resolverProvider.getIfAvailable()).thenReturn(null)
    }

    @AfterEach
    fun cleanup() {
        RequestContext.clear()
        UserContext.clear()
        SecurityContextHolder.clearContext()
    }

    /** 构造一个带 tenant_id claim 的 JwtAuthenticationToken 并放入 SecurityContext。 */
    private fun authenticateWithTenant(tenantId: Long, userId: Long = 1L) {
        val jwt = Jwt.withTokenValue("fake")
            .header("alg", "none")
            .claim("tenant_id", tenantId.toString())
            .claim("user_id", userId.toString())
            .subject("alice")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(3600))
            .build()
        SecurityContextHolder.setContext(SecurityContextImpl(JwtAuthenticationToken(jwt, emptyList())))
    }

    private fun mockRequest(
        method: String = "GET",
        uri: String = "/admv1/users",
        headers: Map<String, String> = emptyMap()
    ) {
        `when`(request.method).thenReturn(method)
        `when`(request.requestURI).thenReturn(uri)
        `when`(request.serverName).thenReturn("localhost")
        headers.forEach { (k, v) -> `when`(request.getHeader(k)).thenReturn(v) }
        `when`(request.getParameter(Mockito.anyString())).thenReturn(null)
        `when`<java.util.Enumeration<String>>(request.parameterNames)
            .thenReturn(java.util.Collections.enumeration(emptyList()))
        `when`(request.cookies).thenReturn(null)
    }

    private fun mockSpace(spaceId: Long, tenantId: Long, uuid: String = TEST_SPACE_UUID): SpaceResp =
        SpaceResp(
            id = uuid, internalId = spaceId, code = "space-code", name = "Test Space",
            tenantId = tenantId.toString(), internalTenantId = tenantId, description = null,
            status = 1, createdAt = "2026-01-01T00:00:00Z", updatedAt = "2026-01-01T00:00:00Z"
        )

    private fun mockTenant(tenantId: Long, code: String): TenantResp =
        TenantResp(id = "t-$tenantId", internalId = tenantId, code = code, name = code)

    /**
     * 构造一个 FilterChain，其 doFilter 回调执行 [assertions]——此时 filter 已设置
     * RequestContext，但尚未执行 finally clear。
     */
    private fun chainWith(assertions: () -> Unit = {}): FilterChain {
        val chain = Mockito.mock(FilterChain::class.java)
        Mockito.doAnswer {
            assertions()
            null
        }.`when`(chain).doFilter(request, response)
        return chain
    }

    @Nested
    @DisplayName("JWT 与 header tenant 一致时")
    inner class MatchingTenant {

        @Test
        fun `JWT tenant 与 X-Tenant-Id header 一致 - 设置 RequestContext tenant`() {
            authenticateWithTenant(tenantId = 100L)
            mockRequest(headers = mapOf("X-Tenant-Id" to "100"))
            `when`(tenantService.getTenantById(100L)).thenReturn(mockTenant(100L, "acme"))

            val chain = chainWith {
                assertEquals(100L, RequestContext.getTenantId())
                assertEquals("acme", RequestContext.getTenantCode())
            }
            filter.doFilter(request, response, chain)
            mockitoVerify(chain).doFilter(request, response)
        }

        @Test
        fun `JWT tenant 存在但无 X-Tenant-Id header - 使用 JWT tenant`() {
            authenticateWithTenant(tenantId = 100L)
            mockRequest()
            `when`(tenantService.getTenantById(100L)).thenReturn(mockTenant(100L, "acme"))

            val chain = chainWith {
                assertEquals(100L, RequestContext.getTenantId())
            }
            filter.doFilter(request, response, chain)
        }

        @Test
        fun `space 解析出的 tenant 与 JWT 一致 - 通过`() {
            authenticateWithTenant(tenantId = 100L)
            val space = mockSpace(spaceId = 1L, tenantId = 100L)
            mockRequest(headers = mapOf("X-Space-Id" to TEST_SPACE_UUID))
            `when`(spaceService.getByUuid(TEST_SPACE_UUID)).thenReturn(space)

            val chain = chainWith {
                assertEquals(100L, RequestContext.getTenantId())
                assertEquals(1L, RequestContext.getSpaceId())
            }
            filter.doFilter(request, response, chain)
        }
    }

    @Nested
    @DisplayName("JWT 与 header tenant 不一致时 - 必须抛 TenantMismatchException")
    inner class MismatchedTenant {

        @Test
        fun `JWT tenant=A 但 X-Tenant-Id=B - 抛异常`() {
            authenticateWithTenant(tenantId = 100L)
            mockRequest(headers = mapOf("X-Tenant-Id" to "200"))
            val chain = chainWith {}

            val ex = assertThrows<TenantMismatchException> {
                filter.doFilter(request, response, chain)
            }
            assertEquals(100L, ex.jwtTenantId)
            assertEquals(200L, ex.declaredTenantId)
            Mockito.verifyNoInteractions(chain)
        }

        // ---- R8a：X-Tenant-Id 的官方形态是租户 uuid，此前只按数字解析，uuid 落 null 被静默忽略 ----

        @Test
        fun `JWT tenant=A 而 X-Tenant-Id 传 tenant-B 的 uuid - 抛异常`() {
            authenticateWithTenant(tenantId = 100L)
            mockRequest(headers = mapOf("X-Tenant-Id" to TENANT_B_UUID))
            `when`(tenantService.getTenantByUuid(TENANT_B_UUID))
                .thenReturn(TenantResp(id = TENANT_B_UUID, internalId = 200L, code = "b"))
            val chain = chainWith {}

            val ex = assertThrows<TenantMismatchException> {
                filter.doFilter(request, response, chain)
            }
            assertEquals(200L, ex.declaredTenantId, "声明的租户应按 uuid 解析成内部 id 参与比对")
            Mockito.verifyNoInteractions(chain)
        }

        @Test
        fun `JWT tenant=A 而 X-Tenant-Id 传本租户 uuid - 通过`() {
            authenticateWithTenant(tenantId = 100L)
            mockRequest(headers = mapOf("X-Tenant-Id" to TENANT_A_UUID))
            `when`(tenantService.getTenantByUuid(TENANT_A_UUID))
                .thenReturn(TenantResp(id = TENANT_A_UUID, internalId = 100L, code = "acme"))
            `when`(tenantService.getTenantById(100L)).thenReturn(mockTenant(100L, "acme"))
            val chain = chainWith { assertEquals(100L, RequestContext.getTenantId()) }

            filter.doFilter(request, response, chain)
        }

        @Test
        fun `X-Tenant-Id 传解析不到的 uuid - 保持忽略语义不报错`() {
            authenticateWithTenant(tenantId = 100L)
            mockRequest(headers = mapOf("X-Tenant-Id" to "00000000-0000-0000-0000-000000000000"))
            `when`(tenantService.getTenantByUuid("00000000-0000-0000-0000-000000000000")).thenReturn(null)
            `when`(tenantService.getTenantById(100L)).thenReturn(mockTenant(100L, "acme"))
            val chain = chainWith { assertEquals(100L, RequestContext.getTenantId()) }

            filter.doFilter(request, response, chain)
        }

        @Test
        fun `space 属于 tenant=A 但 JWT tenant=B - 抛异常`() {
            authenticateWithTenant(tenantId = 100L)
            val space = mockSpace(spaceId = 1L, tenantId = 200L)
            mockRequest(headers = mapOf("X-Space-Id" to TEST_SPACE_UUID))
            `when`(spaceService.getByUuid(TEST_SPACE_UUID)).thenReturn(space)
            val chain = chainWith {}

            val ex = assertThrows<TenantMismatchException> {
                filter.doFilter(request, response, chain)
            }
            assertEquals(100L, ex.jwtTenantId)
            assertEquals(200L, ex.declaredTenantId)
            Mockito.verifyNoInteractions(chain)
        }

        @Test
        fun `跨租户攻击场景 - JWT tenant001 访问 tenant002 的 space`() {
            // 参照原 TenantAdminInterceptorTest.kt:71-96 的设计意图
            authenticateWithTenant(tenantId = 1L)
            val victimUuid = "01923f8e-aaaa-7c3d-8e4f-5a6b7c8d9e0f"
            val victimSpace = mockSpace(spaceId = 99L, tenantId = 2L, uuid = victimUuid)
            mockRequest(headers = mapOf("X-Space-Id" to victimUuid))
            `when`(spaceService.getByUuid(victimUuid)).thenReturn(victimSpace)

            assertThrows<TenantMismatchException> {
                filter.doFilter(request, response, chainWith {})
            }
        }
    }

    @Nested
    @DisplayName("租户不匹配 - 委托 MVC 异常解析器（R15）")
    inner class MismatchDelegatedToMvcResolver {

        /** JWT 属于租户 100，X-Space-Id 却指向租户 200 的 space——典型的跨租户越权请求。 */
        private fun crossTenantSpaceRequest(): FilterChain {
            authenticateWithTenant(tenantId = 100L)
            `when`(spaceService.getByUuid(TEST_SPACE_UUID)).thenReturn(mockSpace(spaceId = 1L, tenantId = 200L))
            mockRequest(headers = mapOf("X-Space-Id" to TEST_SPACE_UUID))
            return chainWith {}
        }

        @Test
        fun `解析器接管时不再继续过滤链也不上抛`() {
            `when`(resolverProvider.getIfAvailable()).thenReturn(resolver)
            `when`(
                resolver.resolveException(
                    ArgumentMatchers.same(request), ArgumentMatchers.same(response),
                    ArgumentMatchers.isNull<HandlerMethod>(), ArgumentMatchers.any(TenantMismatchException::class.java)
                )
            ).thenReturn(ModelAndView())
            val chain = crossTenantSpaceRequest()

            assertDoesNotThrow { filter.doFilter(request, response, chain) }

            // 交给解析器的正是租户不匹配异常（携带 JWT 租户与声明租户，审计要靠它们）
            val delegated = ArgumentCaptor.forClass(Exception::class.java)
            mockitoVerify(resolver).resolveException(
                ArgumentMatchers.same(request), ArgumentMatchers.same(response),
                ArgumentMatchers.isNull<HandlerMethod>(), delegated.capture()
            )
            val mismatch = assertIs<TenantMismatchException>(delegated.value)
            assertEquals(100L, mismatch.jwtTenantId)
            assertEquals(200L, mismatch.declaredTenantId)
            Mockito.verifyNoInteractions(chain)
            // 请求被拒绝后 finally 仍清理线程上下文
            assertNull(RequestContext.getTenantId())
            assertNull(UserContext.get().tenantId)
        }

        @Test
        fun `解析器未接管时原样上抛`() {
            `when`(resolverProvider.getIfAvailable()).thenReturn(resolver)
            `when`(
                resolver.resolveException(
                    ArgumentMatchers.same(request), ArgumentMatchers.same(response),
                    ArgumentMatchers.isNull<HandlerMethod>(), ArgumentMatchers.any(TenantMismatchException::class.java)
                )
            ).thenReturn(null)
            val chain = crossTenantSpaceRequest()

            assertThrows<TenantMismatchException> { filter.doFilter(request, response, chain) }

            Mockito.verifyNoInteractions(chain)
            assertNull(UserContext.get().tenantId)
        }

        @Test
        fun `解析器自身出错时原样上抛最初的租户不匹配异常`() {
            `when`(resolverProvider.getIfAvailable()).thenReturn(resolver)
            `when`(
                resolver.resolveException(
                    ArgumentMatchers.same(request), ArgumentMatchers.same(response),
                    ArgumentMatchers.isNull<HandlerMethod>(), ArgumentMatchers.any(TenantMismatchException::class.java)
                )
            ).thenThrow(IllegalStateException("advice exploded"))
            val chain = crossTenantSpaceRequest()

            // 次生异常不得掩盖"租户不匹配"这一事实
            assertThrows<TenantMismatchException> { filter.doFilter(request, response, chain) }

            Mockito.verifyNoInteractions(chain)
            assertNull(UserContext.get().tenantId)
        }
    }

    @Nested
    @DisplayName("匿名 / 预认证请求（无 JWT）")
    inner class AnonymousRequests {

        @Test
        fun `无 JWT 时 X-Tenant-Id header 被信任（登录流程需要）`() {
            mockRequest(headers = mapOf("X-Tenant-Id" to "100"))
            `when`(tenantService.getTenantById(100L)).thenReturn(mockTenant(100L, "acme"))

            val chain = chainWith {
                assertEquals(100L, RequestContext.getTenantId())
            }
            filter.doFilter(request, response, chain)
        }

        @Test
        fun `无 JWT 且无 header - tenantId 为 null`() {
            mockRequest()
            val chain = chainWith {
                assertNull(RequestContext.getTenantId())
            }
            filter.doFilter(request, response, chain)
        }
    }

    @Nested
    @DisplayName("机器 token 的用户上下文（R12c）")
    inner class MachineTokenUserContext {

        /** client_credentials 机器 token：没有 user_id claim，主体由 membership_id（服务账号的成员关系）标识 */
        private fun authenticateWithClaims(vararg claims: Pair<String, Long>) {
            val builder = Jwt.withTokenValue("token").header("alg", "none").subject("subject")
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(3600))
            claims.forEach { (name, value) -> builder.claim(name, value.toString()) }
            SecurityContextHolder.setContext(SecurityContextImpl(JwtAuthenticationToken(builder.build(), emptyList())))
        }

        @Test
        fun `机器 token 无 user_id 时 UserContext userId 取 membership_id`() {
            authenticateWithClaims("tenant_id" to 100L, "membership_id" to 4242L)
            mockRequest(uri = "/v1/user/profile")
            `when`(tenantService.getTenantById(100L)).thenReturn(mockTenant(100L, "acme"))

            var userIdSeenByChain: Long? = null
            filter.doFilter(request, response, chainWith { userIdSeenByChain = UserContext.get().userId })

            // 此前只读 user_id：机器 token 访问 /v1/user 端点时用户上下文为空
            assertEquals(4242L, userIdSeenByChain, "机器 token 的 userId 应取 membership_id")
        }

        @Test
        fun `人类 token 以 user_id 为准不被 membership_id 覆盖`() {
            authenticateWithClaims("tenant_id" to 100L, "user_id" to 1L, "membership_id" to 99L)
            mockRequest(uri = "/v1/user/profile")
            `when`(tenantService.getTenantById(100L)).thenReturn(mockTenant(100L, "acme"))

            var userIdSeenByChain: Long? = null
            filter.doFilter(request, response, chainWith { userIdSeenByChain = UserContext.get().userId })

            assertEquals(1L, userIdSeenByChain, "有人类 user_id 时必须以它为准")
        }

        @Test
        fun `两个 claim 都没有时 userId 保持为空`() {
            authenticateWithClaims("tenant_id" to 100L)
            mockRequest(uri = "/v1/user/profile")
            `when`(tenantService.getTenantById(100L)).thenReturn(mockTenant(100L, "acme"))

            var userIdSeenByChain: Long? = -1L
            filter.doFilter(request, response, chainWith { userIdSeenByChain = UserContext.get().userId })

            assertNull(userIdSeenByChain)
        }
    }

    @Nested
    @DisplayName("UserContext 泄漏修复")
    inner class UserContextLeakageFix {

        @Test
        fun `filter 执行后 UserContext 被清理（无跨请求泄漏）`() {
            authenticateWithTenant(tenantId = 100L)
            mockRequest(headers = mapOf("X-Tenant-Id" to "100"))
            `when`(tenantService.getTenantById(100L)).thenReturn(mockTenant(100L, "acme"))

            filter.doFilter(request, response, chainWith {})

            // filter 的 finally 已 clear，UserContext 不应残留
            val ctx = UserContext.get()
            assertNull(ctx.tenantId, "UserContext.tenantId 应在 filter 后被清理")
            assertEquals("", ctx.tenantCode)
        }

        @Test
        fun `filter 抛异常时 UserContext 仍被清理（finally 路径）`() {
            authenticateWithTenant(tenantId = 100L)
            mockRequest(headers = mapOf("X-Tenant-Id" to "200"))

            assertThrows<TenantMismatchException> {
                filter.doFilter(request, response, chainWith {})
            }

            val ctx = UserContext.get()
            assertNull(ctx.tenantId)
        }
    }

    @Nested
    @DisplayName("系统路径豁免")
    inner class SystemPathExemption {

        @Test
        fun `系统租户上下文（sysv1）下不校验 tenant 绑定`() {
            authenticateWithTenant(tenantId = 100L)
            RequestContext.setTenantCode(RequestContext.SYSTEM_TENANT_CODE)
            mockRequest(uri = "/sysv1/tenants", headers = mapOf("X-Tenant-Id" to "200"))

            val chain = chainWith {}
            assertDoesNotThrow {
                filter.doFilter(request, response, chain)
            }
            mockitoVerify(chain).doFilter(request, response)
        }
    }
}
