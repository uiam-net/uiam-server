package net.uiam.agent.controller.mcp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.agent.security.McpSecurityProperties

/**
 * RFC 9728 protected resource metadata（spec §6.5）：MCP 客户端据此发现授权服务器。
 */
class ProtectedResourceMetadataTest {

    @Test
    fun `metadata exposes resource indicator and issuer`() {
        val props = McpSecurityProperties()
        val resp = ProtectedResourceMetadataController(props, "http://localhost:8081")
            .metadata()

        assertEquals("uiam-mcp", resp["resource"])
        assertEquals(listOf("http://localhost:8081"), resp["authorization_servers"])
        assertEquals(listOf("header"), resp["bearer_methods_supported"])
        @Suppress("UNCHECKED_CAST")
        val scopes = resp["scopes_supported"] as List<String>
        assertTrue(scopes.isNotEmpty())
    }
}
