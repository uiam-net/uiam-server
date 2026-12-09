package net.uiam.protocol.oidc.authentication

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2ErrorCodes

/**
 * act 委托链治理（spec §7 #3）：深度上限 + 环检测。
 */
class OAuth2TokenExchangeActChainTest {

    @Test
    fun `depth counts nested act maps`() {
        val l1: Any = mapOf("sub" to "agent1")
        val l2: Any = mapOf("sub" to "agent2", "act" to l1)
        val l3: Any = mapOf("sub" to "agent3", "act" to l2)

        assertEquals(0, OAuth2TokenExchangeAuthenticationProvider.actChainDepth(null))
        assertEquals(0, OAuth2TokenExchangeAuthenticationProvider.actChainDepth("not-a-map"))
        assertEquals(1, OAuth2TokenExchangeAuthenticationProvider.actChainDepth(l1))
        assertEquals(2, OAuth2TokenExchangeAuthenticationProvider.actChainDepth(l2))
        assertEquals(3, OAuth2TokenExchangeAuthenticationProvider.actChainDepth(l3))
    }

    @Test
    fun `subjects collects every sub along the chain`() {
        val l1: Any = mapOf("sub" to "agent1")
        val l2: Any = mapOf("sub" to "agent2", "act" to l1)

        assertEquals(
            setOf("agent1", "agent2"),
            OAuth2TokenExchangeAuthenticationProvider.actChainSubjects(l2)
        )
    }

    @Test
    fun `depth limit rejects exceeding chain`() {
        // 3 层已存在，第 4 跳必须拒绝（MAX=3）
        val existing: Any = mapOf(
            "sub" to "agent3",
            "act" to mapOf("sub" to "agent2", "act" to mapOf("sub" to "agent1"))
        )
        assertEquals(3, OAuth2TokenExchangeAuthenticationProvider.actChainDepth(existing))

        val ex = assertThrows(OAuth2AuthenticationException::class.java) {
            // 委托链超深时 provider 必须抛 INVALID_GRANT
            OAuth2TokenExchangeAuthenticationProvider.assertChainExtendable(
                existing, "agent4"
            )
        }
        assertEquals(OAuth2ErrorCodes.INVALID_GRANT, ex.error.errorCode)
    }

    @Test
    fun `cycle detection rejects actor already in chain`() {
        val existing: Any = mapOf("sub" to "agent2", "act" to mapOf("sub" to "agent1"))

        val ex = assertThrows(OAuth2AuthenticationException::class.java) {
            OAuth2TokenExchangeAuthenticationProvider.assertChainExtendable(
                existing, "agent2" // actor 已在链上 → 环
            )
        }
        assertEquals(OAuth2ErrorCodes.INVALID_GRANT, ex.error.errorCode)
    }

    @Test
    fun `2A agent delegation governance enforces lifecycle, allowDelegation, aic, and per-instance maxDepth`() {
        // 1. 普通 M2M（governance == null）正常放行
        OAuth2TokenExchangeAuthenticationProvider.assertAgentDelegationAllowed(
            governance = null,
            existingAct = mapOf("sub" to "agent1"),
            actorClientId = "agent2"
        )

        // 2. allowDelegation=false 的 Agent 拒绝委托
        val disallowed = OAuth2TokenExchangeAuthenticationProvider.AgentDelegationGovernance(
            lifecycleStatus = "ACTIVE", aic = null, aicStatus = "PENDING", allowDelegation = false, maxDelegationDepth = 3
        )
        assertThrows(OAuth2AuthenticationException::class.java) {
            OAuth2TokenExchangeAuthenticationProvider.assertAgentDelegationAllowed(disallowed, null, "agent1")
        }

        // 3. ORPHANED / SUSPENDED Agent 拒绝委托
        val orphaned = OAuth2TokenExchangeAuthenticationProvider.AgentDelegationGovernance(
            lifecycleStatus = "ORPHANED", aic = null, aicStatus = "PENDING", allowDelegation = true, maxDelegationDepth = 3
        )
        assertThrows(OAuth2AuthenticationException::class.java) {
            OAuth2TokenExchangeAuthenticationProvider.assertAgentDelegationAllowed(orphaned, null, "agent1")
        }

        // 4. 实例级 maxDelegationDepth=1：第 1 跳放行，第 2 跳拒绝
        val depthOne = OAuth2TokenExchangeAuthenticationProvider.AgentDelegationGovernance(
            lifecycleStatus = "ACTIVE", aic = null, aicStatus = "PENDING", allowDelegation = true, maxDelegationDepth = 1
        )
        OAuth2TokenExchangeAuthenticationProvider.assertAgentDelegationAllowed(depthOne, null, "agent1")
        assertThrows(OAuth2AuthenticationException::class.java) {
            OAuth2TokenExchangeAuthenticationProvider.assertAgentDelegationAllowed(
                depthOne, mapOf("sub" to "agent1"), "agent2"
            )
        }
    }
}
