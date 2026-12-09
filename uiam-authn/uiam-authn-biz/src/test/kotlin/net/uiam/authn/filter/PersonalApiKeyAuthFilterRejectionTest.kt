package net.uiam.authn.filter

import jakarta.servlet.FilterChain
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
import org.mockito.Mockito.eq
import org.mockito.Mockito.isNull
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpHeaders
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.ModelAndView
import net.uiam.authn.domain.entity.CredentialEntity
import net.uiam.authn.repository.CredentialRepository
import net.uiam.core.context.RequestContext
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.OffsetDateTime

/**
 * Personal API Key 被拒的出口（R8）。
 *
 * 此前过滤器手写已退役的 `{code:401, msg, timestamp, path}` 响应体。现在交给 MVC 异常解析器
 * （真实应用里即统一错误出口）：无效 / 缺失 → `credential_invalid`，已过期 → `api_key_expired`，
 * 已失效 → `api_key_revoked`；密钥库自身故障不再伪装成 401 认证失败，而是 500 `system_error`。
 * 解析器缺席时只写状态码。
 */
class PersonalApiKeyAuthFilterRejectionTest {

    private val credentialStore = mock(CredentialRepository::class.java)
    private val roleRepository = mock(RoleRepository::class.java)
    private val subjectRoleRepository = mock(SubjectRoleRepository::class.java)
    private val resolver = mock(HandlerExceptionResolver::class.java)

    private val request = MockHttpServletRequest("GET", "/v1/me/profile").apply {
        setAttribute(BearerTokenRouterFilter.ATTR_TOKEN_TYPE, BearerTokenRouterFilter.TOKEN_TYPE_API_KEY)
        setAttribute(BearerTokenRouterFilter.ATTR_RAW_TOKEN, "pk-test")
    }
    private val response = MockHttpServletResponse()
    private var chainReached = false
    private val chain = FilterChain { _, _ -> chainReached = true }

    private fun filter(resolvers: ObjectProvider<HandlerExceptionResolver>?): PersonalApiKeyAuthFilter =
        PersonalApiKeyAuthFilter(credentialStore, roleRepository, subjectRoleRepository, resolvers)

    @Suppress("UNCHECKED_CAST")
    private fun resolvers(): ObjectProvider<HandlerExceptionResolver> {
        val provider = mock(ObjectProvider::class.java) as ObjectProvider<HandlerExceptionResolver>
        `when`(provider.ifAvailable).thenReturn(resolver)
        `when`(resolver.resolveException(any(), any(), isNull(), any())).thenReturn(ModelAndView())
        return provider
    }

    private fun run(filter: PersonalApiKeyAuthFilter) {
        chainReached = false
        filter.doFilter(request, response, chain)
    }

    private fun delegated(): ProblemException {
        val captured = ArgumentCaptor.forClass(Exception::class.java)
        verify(resolver).resolveException(eq(request), eq(response), isNull(), captured.capture())
        return captured.value as ProblemException
    }

    private fun sha256(input: String): String =
        MessageDigest.getInstance("SHA-256").digest(input.toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    @Test
    fun `unknown key leaves as credential_invalid through the unified exit`() {
        `when`(credentialStore.listActiveApiKeys()).thenReturn(emptyList())

        run(filter(resolvers()))

        val problem = delegated()
        assertEquals("credential_invalid", problem.code)
        assertEquals("API Key 无效", problem.detail)
        assertEquals("Bearer", response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
        assertFalse(chainReached)
    }

    @Test
    fun `expired key leaves as api_key_expired`() {
        `when`(credentialStore.listActiveApiKeys()).thenReturn(
            listOf(
                CredentialEntity(
                    identifier = sha256("pk-test"),
                    status = CredentialEntity.STATUS_ACTIVE,
                    expiresAt = OffsetDateTime.now().minusMinutes(1),
                    membershipId = 42,
                )
            )
        )

        run(filter(resolvers()))

        assertEquals("api_key_expired", delegated().code)
        assertEquals("Bearer", response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
        assertFalse(chainReached)
    }

    @Test
    fun `inactive key leaves as api_key_revoked`() {
        `when`(credentialStore.listActiveApiKeys()).thenReturn(
            listOf(CredentialEntity(identifier = sha256("pk-test"), status = 0, membershipId = 42))
        )

        run(filter(resolvers()))

        assertEquals("api_key_revoked", delegated().code)
        assertFalse(chainReached)
    }

    @Test
    fun `credential store failure leaves as system_error instead of an authentication failure`() {
        `when`(credentialStore.listActiveApiKeys()).thenThrow(IllegalStateException("db down"))

        run(filter(resolvers()))

        assertEquals("system_error", delegated().code)
        // 质询头只随 401 出：500 上带 WWW-Authenticate 会让客户端误以为是凭据问题而重试 / 重登
        assertNull(response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
        assertFalse(chainReached)
    }

    @Test
    fun `valid key still continues down the chain`() {
        `when`(credentialStore.listActiveApiKeys()).thenReturn(
            listOf(CredentialEntity(identifier = sha256("pk-test"), status = CredentialEntity.STATUS_ACTIVE, membershipId = 42))
        )

        try {
            run(filter(resolvers()))
        } finally {
            SecurityContextHolder.clearContext()
        }

        assertTrue(chainReached)
    }

    @Test
    fun `valid key pins RequestContext tenantId from the credential`() {
        `when`(credentialStore.listActiveApiKeys()).thenReturn(
            listOf(
                CredentialEntity(
                    identifier = sha256("pk-test"),
                    status = CredentialEntity.STATUS_ACTIVE,
                    membershipId = 42,
                    tenantId = 7L,
                )
            )
        )

        try {
            run(filter(null))
            assertTrue(chainReached)
            assertEquals(7L, RequestContext.getTenantId())
        } finally {
            SecurityContextHolder.clearContext()
            RequestContext.clear()
        }
    }

    @Test
    fun `credential without tenantId does not fabricate a tenant`() {
        `when`(credentialStore.listActiveApiKeys()).thenReturn(
            listOf(CredentialEntity(identifier = sha256("pk-test"), status = CredentialEntity.STATUS_ACTIVE, membershipId = 42))
        )

        try {
            run(filter(null))
            assertTrue(chainReached)
            assertNull(RequestContext.getTenantId())
        } finally {
            SecurityContextHolder.clearContext()
            RequestContext.clear()
        }
    }

    @Test
    fun `without a resolver only the status is written`() {
        `when`(credentialStore.listActiveApiKeys()).thenReturn(emptyList())

        run(filter(null))

        assertTrue(response.contentAsString.isEmpty())
        assertEquals(401, response.status)
    }
}
