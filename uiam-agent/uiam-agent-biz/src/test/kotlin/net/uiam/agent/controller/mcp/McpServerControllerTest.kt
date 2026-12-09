package net.uiam.agent.controller.mcp

import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.springframework.security.core.Authentication
import org.springframework.security.core.context.SecurityContextHolder
import net.uiam.agent.domain.resp.AgentToolResp
import net.uiam.agent.service.IAgentToolService
import net.uiam.agent.service.ToolExecutionService
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * [McpServerController] 测试（P4 MCP 协议层）。
 *
 * 验证 JSON-RPC 2.0 路由与响应形态——这是 MCP 端点的入口契约。
 * 工具执行的实际逻辑由 ToolExecutionService 的测试覆盖。
 *
 * 使用原生 Mockito mock toolService + executionService。
 *
 * @author UIAM Team
 */
@DisplayName("McpServerController - JSON-RPC 路由")
class McpServerControllerTest {

    private val toolService: IAgentToolService = Mockito.mock(IAgentToolService::class.java)
    private val executionService: ToolExecutionService = Mockito.mock(ToolExecutionService::class.java)
    private val objectMapper = JsonMapper.builder().findAndAddModules().build()
    private val controller = McpServerController(toolService, executionService, objectMapper)

    @BeforeEach
    fun setupSecurityContext() {
        // MCP 端点要求已认证主体；mock 一个最小 Authentication
        val auth = Mockito.mock(Authentication::class.java)
        `when`(auth.isAuthenticated).thenReturn(true)
        `when`(auth.authorities).thenReturn(emptyList())
        SecurityContextHolder.getContext().authentication = auth
    }

    private fun rpc(method: String, params: Map<String, Any> = emptyMap(), id: Any = 1): Map<String, Any> {
        val body = mutableMapOf<String, Any>("jsonrpc" to "2.0", "method" to method, "id" to id)
        if (params.isNotEmpty()) body["params"] = params
        return body
    }

    /** 先 initialize 拿到合法 Mcp-Session-Id，供非 initialize 方法使用。 */
    private fun newSessionId(): String =
        controller.handle(rpc("initialize"), null).headers.getFirst(McpServerController.SESSION_HEADER)!!

    @Nested
    @DisplayName("initialize")
    inner class Initialize {

        @Test
        fun `initialize 返回协议版本和 server capabilities`() {
            val resp = controller.handle(rpc("initialize"), null)
            val body = resp.body!!
            assertEquals("2.0", body["jsonrpc"])
            assertEquals(1, body["id"])
            @Suppress("UNCHECKED_CAST")
            val result = body["result"] as Map<String, Any>
            assertEquals("2025-11-25", result["protocolVersion"])
            assertNotNull(resp.headers.getFirst(McpServerController.SESSION_HEADER), "initialize 应分配 Mcp-Session-Id")
            @Suppress("UNCHECKED_CAST")
            val caps = result["capabilities"] as Map<String, Any>
            assertTrue(caps.containsKey("tools"), "应声明 tools capability")
            @Suppress("UNCHECKED_CAST")
            val serverInfo = result["serverInfo"] as Map<String, Any>
            assertEquals("uiam-mcp", serverInfo["name"])
        }
    }

    @Nested
    @DisplayName("tools/list")
    inner class ToolsList {

        @Test
        fun `tools list 返回当前主体有权限的工具`() {
            val tool = AgentToolResp(
                id = "tool-uuid-1",
                name = "search",
                displayName = "搜索",
                description = "搜索工具",
                inputSchema = """{"type":"object","properties":{"query":{"type":"string"}}}""",
                handlerType = "INTERNAL_BEAN",
                requiredPermission = "tool:search:execute",
                status = 1
            )
            `when`(toolService.listToolsForCurrentSubject()).thenReturn(listOf(tool))

            val sessionId = newSessionId()
            val resp = controller.handle(rpc("tools/list"), null, sessionId)
            val body = resp.body!!
            @Suppress("UNCHECKED_CAST")
            val result = body["result"] as Map<String, Any>
            @Suppress("UNCHECKED_CAST")
            val tools = result["tools"] as List<Map<String, Any>>
            assertEquals(1, tools.size)
            assertEquals("search", tools[0]["name"])
            assertEquals("搜索工具", tools[0]["description"])
        }

        @Test
        fun `tools list 无权限工具时返回空列表`() {
            `when`(toolService.listToolsForCurrentSubject()).thenReturn(emptyList())

            val sessionId = newSessionId()
            val resp = controller.handle(rpc("tools/list"), null, sessionId)
            val body = resp.body!!
            @Suppress("UNCHECKED_CAST")
            val result = body["result"] as Map<String, Any>
            @Suppress("UNCHECKED_CAST")
            val tools = result["tools"] as List<*>
            assertTrue(tools.isEmpty())
        }
    }

    @Nested
    @DisplayName("tools/call")
    inner class ToolsCall {

        @Test
        fun `tools call 成功执行并返回 MCP 结果格式`() {
            val expectedResult = mapOf(
                "content" to listOf(mapOf("type" to "text", "text" to "result data")),
                "is_error" to false
            )
            `when`(executionService.executeTool("search", mapOf("query" to "test"))).thenReturn(expectedResult)

            val params = mapOf(
                "name" to "search",
                "arguments" to mapOf("query" to "test")
            )
            val resp = controller.handle(rpc("tools/call", params), null, newSessionId())
            val body = resp.body!!
            @Suppress("UNCHECKED_CAST")
            val result = body["result"] as Map<String, Any>
            assertEquals(expectedResult, result)
        }

        @Test
        fun `tools call 权限不足时返回错误（不抛 500）`() {
            `when`(executionService.executeTool("admin_tool", emptyMap()))
                .thenThrow(
                    net.uiam.core.exception.AuthorizationException(
                        net.uiam.core.domain.enums.ErrorCodeEnum.ACCESS_DENIED,
                        "缺少工具权限"
                    )
                )

            val params = mapOf("name" to "admin_tool", "arguments" to emptyMap<String, Any>())
            val resp = controller.handle(rpc("tools/call", params), null, newSessionId())
            val body = resp.body!!
            // 应返回 JSON-RPC error，不是 500
            assertNotNull(body["error"], "权限不足应返回 JSON-RPC error")
            @Suppress("UNCHECKED_CAST")
            val error = body["error"] as Map<String, Any>
            assertNotNull(error["message"])
        }
    }

    @Nested
    @DisplayName("错误路由")
    inner class ErrorRouting {

        @Test
        fun `未知 method 返回 Method not found 错误`() {
            val resp = controller.handle(rpc("unknown/method"), null, newSessionId())
            val body = resp.body!!
            assertNotNull(body["error"])
            @Suppress("UNCHECKED_CAST")
            val error = body["error"] as Map<String, Any>
            assertEquals(-32601, error["code"])
        }

        @Test
        fun `null method 返回错误`() {
            val body = mapOf("jsonrpc" to "2.0", "id" to 1)  // 无 method
            val resp = controller.handle(body, null, newSessionId())
            val respBody = resp.body!!
            assertNotNull(respBody["error"])
        }
    }
}
