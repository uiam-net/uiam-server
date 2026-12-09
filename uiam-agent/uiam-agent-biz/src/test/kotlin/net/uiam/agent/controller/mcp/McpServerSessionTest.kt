package net.uiam.agent.controller.mcp

import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.agent.service.IAgentToolService
import net.uiam.agent.service.ToolExecutionService

/**
 * MCP 协议升级 + 会话（spec §7 #4）：2025-11-25 + Mcp-Session-Id 生命周期。
 */
class McpServerSessionTest {

    private val toolService: IAgentToolService = Mockito.mock(IAgentToolService::class.java)
    private val executionService: ToolExecutionService = Mockito.mock(ToolExecutionService::class.java)
    private val controller = McpServerController(toolService, executionService, JsonMapper.builder().findAndAddModules().build())

    private fun rpc(method: String, id: Any = 1): Map<String, Any> =
        mapOf("jsonrpc" to "2.0", "method" to method, "id" to id)

    @Test
    fun `initialize returns 2025-11-25 and assigns session id`() {
        val resp = controller.handle(rpc("initialize"), null)
        assertEquals(200, resp.statusCode.value())
        @Suppress("UNCHECKED_CAST")
        val result = resp.body!!["result"] as Map<String, Any>
        assertEquals("2025-11-25", result["protocolVersion"])
        assertNotNull(resp.headers.getFirst("Mcp-Session-Id"))
    }

    @Test
    fun `tools list without session header is rejected with 404`() {
        val resp = controller.handle(rpc("tools/list"), null)
        assertEquals(404, resp.statusCode.value())
    }

    @Test
    fun `tools list with valid session succeeds`() {
        val init = controller.handle(rpc("initialize"), null)
        val sessionId = init.headers.getFirst("Mcp-Session-Id")!!
        val resp = controller.handle(rpc("tools/list"), null, sessionId)
        assertEquals(200, resp.statusCode.value())
    }

    @Test
    fun `unknown session id is rejected with 404`() {
        val resp = controller.handle(rpc("tools/list"), null, "not-a-session")
        assertEquals(404, resp.statusCode.value())
    }
}
