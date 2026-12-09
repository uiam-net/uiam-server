package net.uiam.gateway.higress

import net.uiam.gateway.api.GatewayCapability
import net.uiam.gateway.api.GatewayConfigInput
import net.uiam.gateway.api.GatewayRoute
import net.uiam.gateway.api.UiIamDecisionHeaders
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class HigressGatewayAdapterTest {

    private val adapter = HigressGatewayAdapter()

    private fun input(routes: List<GatewayRoute>) = GatewayConfigInput(
        decisionEndpointUrl = "http://uiam:8081/v1/decisions",
        issuerUrl = "http://localhost:8081",
        jwksUri = "http://localhost:8081/oidc/jwks",
        injectHeaders = UiIamDecisionHeaders.ALL,
        routes = routes,
    )

    private val mcpRoute = GatewayRoute(
        name = "mcp-demo", pathPrefix = "/mcp-demo", upstreamService = "mcp-demo-backend",
        upstreamPort = 80, resourceIndicator = "orders-mcp", toolLevelDecision = true,
    )

    @Test
    fun `metadata and capabilities`() {
        assertEquals("higress", adapter.id)
        assertEquals(setOf(GatewayCapability.ROUTE_PLUGIN_CONFIG), adapter.capabilities())
    }

    @Test
    fun `jwt auth doc matches GW0 verified schema with issuer jwks placeholder`() {
        val result = adapter.generateConfig(input(listOf(mcpRoute)))
        val doc = result.documents.first { it.name == "jwt-auth-consumer" }
        assertTrue(doc.content.contains("issuer: \"http://localhost:8081\""))
        assertTrue(doc.content.contains("jwks: \"<从 http://localhost:8081/oidc/jwks 获取>\""))
        assertTrue(doc.content.contains("global_auth: false"))
        // GW-0 实测：claims_to_verify 字段不存在（验签+exp 为插件内置），不得再生成
        assertTrue(!doc.content.contains("claims_to_verify"))
    }

    @Test
    fun `ext auth doc is fail closed with GW0 verified forward auth shape`() {
        val result = adapter.generateConfig(input(listOf(mcpRoute)))
        val doc = result.documents.first { it.name == "route-mcp-demo" }
        // fail-closed 底线：显式 false，输入不可覆盖
        assertTrue(doc.content.contains("failure_mode_allow: false"))
        // GW-0 实测 endpoint 形态：{服务源名}.static + service_port + path + request_method（无 destination）
        assertTrue(doc.content.contains("endpoint_mode: forward_auth"))
        assertTrue(doc.content.contains("service_name: \"uiam.static\""))
        assertTrue(doc.content.contains("service_port: 8081"))
        assertTrue(doc.content.contains("path: \"/v1/decisions\""))
        assertTrue(doc.content.contains("request_method: POST"))
        assertTrue(doc.content.contains("timeout: 500"))
        // GW-0 实测：allowed_headers 必须显式 exact 放行 authorization 与 x-tenant-id
        assertTrue(doc.content.contains("- exact: \"authorization\""))
        assertTrue(doc.content.contains("- exact: \"x-tenant-id\""))
        // resource indicator 按路由经 headers_to_add 注入
        assertTrue(doc.content.contains("x-uiam-resource: \"orders-mcp\""))
        // 工具级路由开 body 转发 + 1MiB 上限（超限网关 413 = fail-closed）
        assertTrue(doc.content.contains("with_request_body: true"))
        assertTrue(doc.content.contains("max_request_body_bytes: 1048576"))
        // 注入头经 allowed_upstream_headers 逐一 exact 放行
        UiIamDecisionHeaders.ALL.forEach { assertTrue(doc.content.contains("- exact: \"$it\""), "缺注入头 $it") }
        // GW-0 实测不存在的草稿字段不得再出现（路由即匹配域，无 match 字段）
        assertTrue(!doc.content.contains("matched_path"))
        assertTrue(!doc.content.contains("matched_method"))
        assertTrue(!doc.content.contains("match:"))
        assertTrue(!doc.content.contains("destination"))
    }

    @Test
    fun `tool level false disables body forwarding and omits body byte limit`() {
        val plain = mcpRoute.copy(toolLevelDecision = false)
        val result = adapter.generateConfig(input(listOf(plain)))
        val doc = result.documents.first { it.name == "route-mcp-demo" }
        assertTrue(doc.content.contains("with_request_body: false"))
        assertTrue(!doc.content.contains("max_request_body_bytes"))
    }

    @Test
    fun `deterministic output and GW0 calibrated notes present`() {
        val r1 = adapter.generateConfig(input(listOf(mcpRoute)))
        val r2 = adapter.generateConfig(input(listOf(mcpRoute)))
        assertEquals(r1, r2)
        assertTrue(r1.notes.isNotEmpty())
        assertTrue(r1.notes.any { it.contains("GW-0 实测校准") }, "notes 必须包含字段实测校准告示")
        assertTrue(r1.notes.any { it.contains("x-uiam-resource") }, "notes 必须包含 resource indicator 配置提示")
        assertTrue(r1.notes.any { it.contains("锚点路由") }, "notes 必须包含锚点路由告示")
        assertTrue(r1.notes.any { it.contains("FAIL_OPEN") }, "notes 必须包含 wasm FAIL_OPEN 风险告示")
        assertTrue(r1.notes.any { it.contains("decision_id") }, "notes 必须包含 deny 时 decision_id 透传告示")
    }

    @Test
    fun `multiple routes produce one doc each in input order after jwt consumer doc`() {
        // spec §6 验收：多路由生成多文档且顺序稳定——jwt-auth 全局文档在前，路由文档按输入顺序
        val a = mcpRoute.copy(name = "a", pathPrefix = "/a")
        val b = mcpRoute.copy(name = "b", pathPrefix = "/b")
        val result = adapter.generateConfig(input(listOf(a, b)))
        assertEquals(listOf("jwt-auth-consumer", "route-a", "route-b"), result.documents.map { it.name })
    }
}
