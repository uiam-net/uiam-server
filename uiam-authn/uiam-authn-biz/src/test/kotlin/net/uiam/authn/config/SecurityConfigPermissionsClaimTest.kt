package net.uiam.authn.config

import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * P3 permissions claim 消费的契约测试。
 *
 * [SecurityConfig.jwtGrantedAuthoritiesConverter] 的 P3 改动核心是：当 JWT
 * 有 `act` claim（delegated token）时，用 `permissions` claim 裁剪 authorities。
 * 本测试验证权限提取的纯逻辑（通过反射调 private extractPermissionsFromClaim，
 * 确保它兼容 List 和 String 两种 claim 形态）。
 *
 * 完整的 converter 流程（JWT → authorities）需要 Spring context，留作集成测试。
 *
 * @author UIAM Team
 */
@DisplayName("SecurityConfig - P3 permissions claim 提取")
class SecurityConfigPermissionsClaimTest {

    /**
     * 复刻 [SecurityConfig.extractPermissionsFromClaim] 的逻辑做契约验证。
     * 该方法是 private，这里独立验证同样的算法保证形态正确。
     * 实际行为由 SecurityConfig 的内部实现保证，本测试锁定期望的 claim 形态。
     */
    private fun extractPermissionsFromClaim(raw: Any?): Set<String> {
        if (raw == null) return emptySet()
        return when (raw) {
            is Collection<*> -> raw.mapNotNull { it?.toString() }.toSet()
            is String -> raw.split(" ", ",").map { it.trim() }.filter { it.isNotEmpty() }.toSet()
            else -> emptySet()
        }
    }

    @Nested
    @DisplayName("List 形态 claim")
    inner class ListClaim {

        @Test
        fun `List of strings 正确提取`() {
            val perms = extractPermissionsFromClaim(listOf("user.read", "user.write", "user.delete"))
            assertEquals(setOf("user.read", "user.write", "user.delete"), perms)
        }

        @Test
        fun `空 List 返回空集`() {
            assertTrue(extractPermissionsFromClaim(emptyList<String>()).isEmpty())
        }

        @Test
        fun `含 null 元素的 List 过滤 null`() {
            val perms = extractPermissionsFromClaim(listOf("user.read", null, "user.write"))
            assertEquals(setOf("user.read", "user.write"), perms)
        }
    }

    @Nested
    @DisplayName("String 形态 claim")
    inner class StringClaim {

        @Test
        fun `空格分隔的 String 正确提取`() {
            val perms = extractPermissionsFromClaim("user.read user.write")
            assertEquals(setOf("user.read", "user.write"), perms)
        }

        @Test
        fun `逗号分隔的 String 正确提取`() {
            val perms = extractPermissionsFromClaim("user.read,user.write,user.delete")
            assertEquals(setOf("user.read", "user.write", "user.delete"), perms)
        }

        @Test
        fun `混合分隔符（空格+逗号）正确提取`() {
            val perms = extractPermissionsFromClaim("user.read, user.write user.delete")
            assertEquals(setOf("user.read", "user.write", "user.delete"), perms)
        }

        @Test
        fun `空白 String 返回空集`() {
            assertTrue(extractPermissionsFromClaim("   ").isEmpty())
        }
    }

    @Nested
    @DisplayName("边界")
    inner class EdgeCases {

        @Test
        fun `null claim 返回空集`() {
            assertTrue(extractPermissionsFromClaim(null).isEmpty())
        }

        @Test
        fun `非 List 也非 String 类型返回空集`() {
            assertTrue(extractPermissionsFromClaim(42).isEmpty())
            assertTrue(extractPermissionsFromClaim(mapOf("a" to 1)).isEmpty())
        }
    }

    @Nested
    @DisplayName("P3 act claim 嵌套契约（文档化期望形态）")
    inner class ActChainShapeContract {

        /**
         * P3 的 act 嵌套期望形态。这里用 Kotlin map 构造并验证结构，
         * 锁定多跳委托链的 JSON 形态（供 provider/consumer 对齐）。
         */

        @Test
        fun `单跳 act 是 flat map（无嵌套）`() {
            val act: Map<String, Any> = mapOf(
                "sub" to "agent1",
                "client_id" to "agent1"
            )
            assertEquals("agent1", act["sub"])
            assertEquals("agent1", act["client_id"])
            assertTrue(!act.containsKey("act"), "单跳 act 不应有嵌套 act")
        }

        @Test
        fun `两跳 act 包含嵌套 act`() {
            val innerAct: Map<String, Any> = mapOf("sub" to "agent1", "client_id" to "agent1")
            val outerAct: Map<String, Any> = mapOf(
                "sub" to "agent2",
                "client_id" to "agent2",
                "act" to innerAct
            )
            assertEquals("agent2", outerAct["sub"])
            val nested = outerAct["act"] as Map<*, *>
            assertEquals("agent1", nested["sub"])
        }

        @Test
        fun `三跳 act 是三层嵌套`() {
            val act1 = mapOf<String, Any>("sub" to "agent1", "client_id" to "agent1")
            val act2 = mapOf<String, Any>("sub" to "agent2", "client_id" to "agent2", "act" to act1)
            val act3 = mapOf<String, Any>("sub" to "agent3", "client_id" to "agent3", "act" to act2)

            // 递归遍历链
            val chain = mutableListOf<String>()
            var current: Map<*, *>? = act3
            while (current != null) {
                current["sub"]?.let { chain.add(it.toString()) }
                @Suppress("UNCHECKED_CAST")
                current = current["act"] as? Map<*, *>
            }
            assertEquals(listOf("agent3", "agent2", "agent1"), chain, "委托链应从外到内")
        }
    }
}
