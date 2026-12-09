package net.uiam.audit.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import tools.jackson.databind.ObjectMapper

/**
 * 审计双主体解析器测试：人类 / 机器（client_credentials）/ 委托（act）三类 token 的归属语义。
 */
class AuditSubjectResolverTest {

    private val resolver = AuditSubjectResolver(ObjectMapper())

    @AfterEach
    fun cleanup() {
        SecurityContextHolder.clearContext()
    }

    private fun jwt(vararg claims: Pair<String, Any?>): JwtAuthenticationToken {
        val builder = Jwt.withTokenValue("test-token").header("alg", "none")
        claims.forEach { (key, value) ->
            if (value != null) {
                builder.claim(key, value)
            }
        }
        return JwtAuthenticationToken(builder.build())
    }

    private fun authenticate(token: JwtAuthenticationToken) {
        SecurityContextHolder.getContext().authentication = token
    }

    @Test
    fun `no authentication resolves to null`() {
        assertNull(resolver.resolve())
    }

    @Test
    fun `non-jwt authentication resolves to null`() {
        SecurityContextHolder.getContext().authentication =
            UsernamePasswordAuthenticationToken("principal", "credentials")
        assertNull(resolver.resolve())
    }

    @Test
    fun `human token resolves actor as user with no on-behalf-of`() {
        authenticate(
            jwt(
                "sub" to "zhangsan",
                "user_id" to 10001L
            )
        )

        val subject = resolver.resolve()!!

        assertEquals(AuditSubjectResolver.SUBJECT_TYPE_USER, subject.subjectType)
        assertEquals(10001L, subject.actorMembershipId)
        assertEquals("zhangsan", subject.actorName)
        assertNull(subject.onBehalfOfId)
        assertNull(subject.onBehalfOfName)
        assertNull(subject.actChainJson)
    }

    @Test
    fun `machine token resolves actor as service account membership`() {
        authenticate(
            jwt(
                "sub" to "crm-40101-integration-client",
                "principal_type" to "machine",
                "membership_id" to 20002L
            )
        )

        val subject = resolver.resolve()!!

        assertEquals(AuditSubjectResolver.SUBJECT_TYPE_MACHINE, subject.subjectType)
        assertEquals(20002L, subject.actorMembershipId)
        assertEquals("crm-40101-integration-client", subject.actorName)
        assertNull(subject.onBehalfOfId)
        assertNull(subject.actChainJson)
    }

    @Test
    fun `legacy client principal_type is also treated as machine`() {
        authenticate(
            jwt(
                "sub" to "legacy-client",
                "principal_type" to "client"
            )
        )

        val subject = resolver.resolve()!!

        assertEquals(AuditSubjectResolver.SUBJECT_TYPE_MACHINE, subject.subjectType)
        assertEquals("legacy-client", subject.actorName)
    }

    @Test
    fun `delegated token resolves actor as agent and on-behalf-of as user`() {
        // agent1 代表 zhangsan 操作
        authenticate(
            jwt(
                "sub" to "zhangsan",
                "user_id" to 10001L,
                "act" to mapOf(
                    "sub" to "agent1-client",
                    "client_id" to "agent1-client"
                )
            )
        )

        val subject = resolver.resolve()!!

        assertEquals(AuditSubjectResolver.SUBJECT_TYPE_MACHINE, subject.subjectType)
        assertEquals("agent1-client", subject.actorName)
        assertNull(subject.actorMembershipId) // act.sub 是 clientId，不是 membership id
        assertEquals(10001L, subject.onBehalfOfId)
        assertEquals("zhangsan", subject.onBehalfOfName)
        assertTrue(subject.actChainJson!!.contains("agent1-client"))
    }

    @Test
    fun `multi-hop delegated token keeps full nested act chain`() {
        // agent2 → agent1 → zhangsan（P3 多跳嵌套）
        authenticate(
            jwt(
                "sub" to "zhangsan",
                "user_id" to 10001L,
                "act" to mapOf(
                    "sub" to "agent2-client",
                    "client_id" to "agent2-client",
                    "act" to mapOf(
                        "sub" to "agent1-client",
                        "client_id" to "agent1-client"
                    )
                )
            )
        )

        val subject = resolver.resolve()!!

        assertEquals(AuditSubjectResolver.SUBJECT_TYPE_MACHINE, subject.subjectType)
        assertEquals("agent2-client", subject.actorName) // 链尾是实际执行者
        assertEquals("zhangsan", subject.onBehalfOfName)
        val chain = subject.actChainJson!!
        assertTrue(chain.contains("agent2-client"))
        assertTrue(chain.contains("agent1-client"))
    }
}
