package net.uiam.agent.controller.mcp

import org.springframework.beans.factory.annotation.Value
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.security.McpSecurityProperties

/**
 * RFC 9728 Protected Resource Metadata（spec §6.5）。
 *
 * MCP 客户端（及任何 OAuth 客户端）请求受保护资源收到 401 后，按规范先取
 * /.well-known/oauth-protected-resource 发现 authorization_servers，再走 AS metadata。
 */
@RestController
class ProtectedResourceMetadataController(
    private val props: McpSecurityProperties,
    @Value("\${uiam.oauth2.issuer-url:http://localhost:8081}") private val issuerUrl: String
) {

    @GetMapping("/.well-known/oauth-protected-resource")
    fun metadata(): Map<String, Any> = mapOf(
        "resource" to props.resourceIndicator,
        "authorization_servers" to listOf(issuerUrl),
        // 工具权限 code（tool:xxx:yyy）的聚合展示由 P6 随模板权限收紧；先给稳定读法
        "scopes_supported" to listOf("tool:read", "tool:execute"),
        "bearer_methods_supported" to listOf("header")
    )
}
