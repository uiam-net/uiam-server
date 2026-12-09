package net.uiam.agent.controller.mcp

import tools.jackson.databind.ObjectMapper
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.domain.resp.AgentToolResp
import net.uiam.agent.service.IAgentToolService
import net.uiam.agent.service.ToolExecutionService

/**
 * MCP Server Endpoint
 *
 * 实现 JSON-RPC 2.0 over HTTP 的最小 MCP 服务端（Streamable HTTP 语义），支持：
 * - initialize（协议版本 2025-11-25，分配 Mcp-Session-Id 会话）
 * - tools/list（基于当前主体权限过滤）
 * - tools/call（调用前校验 required_permission）
 *
 * 会话生命周期：initialize 分配会话并写入 Mcp-Session-Id 响应头；除 initialize 外的
 * 请求必须携带该头且会话已知，否则返回 HTTP 404（MCP Streamable HTTP 语义）。
 *
 * 路径：/mcp
 *
 * 注：该端点的鉴权由 SecurityConfig 单独配置（Bearer token）；此处仅处理协议逻辑。
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
@RestController
@RequestMapping("/mcp")
class McpServerController(
    private val toolService: IAgentToolService,
    private val executionService: ToolExecutionService,
    @Qualifier("internalJsonMapper")
    private val objectMapper: ObjectMapper
) {

    companion object {
        /** MCP 协议版本：2025-11-25 周年版（授权发现增强）。 */
        const val PROTOCOL_VERSION = "2025-11-25"
        const val SESSION_HEADER = "Mcp-Session-Id"
    }

    private val logger = LoggerFactory.getLogger(McpServerController::class.java)

    /** 进程内会话注册表（单实例；多实例/重启语义后置到 P7，用 Redis 或粘性路由）。 */
    private val sessions = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    @PostMapping
    fun handle(
        @RequestBody body: Map<String, Any>,
        @RequestHeader(value = "Authorization", required = false) @Suppress("UNUSED_PARAMETER") authHeader: String?,
        @RequestHeader(value = SESSION_HEADER, required = false) sessionId: String? = null
    ): ResponseEntity<Map<String, Any?>> {
        val method = body["method"]?.toString()
        val id = body["id"]

        logger.debug("MCP 请求: method={}, id={}", method, id)

        if (method != "initialize") {
            // MCP Streamable HTTP：未知/缺失会话 → 404
            if (sessionId == null || sessionId !in sessions) {
                logger.debug("MCP 请求被拒绝（无有效会话）: method={}, sessionId={}", method, sessionId)
                return ResponseEntity.notFound().build<Map<String, Any?>>()
            }
        }

        return when (method) {
            "initialize" -> {
                val newSessionId = java.util.UUID.randomUUID().toString()
                sessions.add(newSessionId)
                ResponseEntity.ok()
                    .header(SESSION_HEADER, newSessionId)
                    .body(
                        jsonRpcResult(
                            id,
                            mapOf(
                                "protocolVersion" to PROTOCOL_VERSION,
                                "capabilities" to mapOf("tools" to emptyMap<String, Any>()),
                                "serverInfo" to mapOf("name" to "uiam-mcp", "version" to "1.0.0")
                            )
                        )
                    )
            }
            "tools/list" -> ResponseEntity.ok(
                jsonRpcResult(
                    id,
                    mapOf("tools" to toolService.listToolsForCurrentSubject().map { it.toMcpTool() })
                )
            )
            "tools/call" -> ResponseEntity.ok(handleToolsCall(id, body))
            else -> ResponseEntity.ok(jsonRpcError(id, -32601, "Method not found"))
        }
    }

    /**
     * 处理 tools/call：从 params 中解析 name 与 arguments，调用执行服务。
     */
    @Suppress("UNCHECKED_CAST")
    private fun handleToolsCall(id: Any?, body: Map<String, Any>): Map<String, Any?> {
        return try {
            val params = (body["params"] as? Map<String, Any>) ?: emptyMap()
            val name = params["name"]?.toString()
                ?: return jsonRpcError(id, -32602, "Missing params.name")

            val arguments = (params["arguments"] as? Map<String, Any>) ?: emptyMap()

            val result = executionService.executeTool(name, arguments)
            jsonRpcResult(id, result)
        } catch (e: Exception) {
            logger.warn("MCP tools/call 执行失败: id={}, error={}", id, e.message)
            jsonRpcError(id, -32000, e.message ?: "Tool execution failed")
        }
    }

    /**
     * 将工具响应转换为 MCP tools/list 中的 tool 对象。
     */
    private fun AgentToolResp.toMcpTool(): Map<String, Any?> {
        val schema: Map<String, Any?> = parseInputSchema(inputSchema)
        return mapOf(
            "name" to name,
            "description" to description,
            "inputSchema" to schema
        )
    }

    /**
     * 将 input_schema 字符串解析为 Map；失败时返回空 schema（MCP 要求 object 类型）。
     */
    private fun parseInputSchema(raw: String?): Map<String, Any?> {
        if (raw.isNullOrBlank()) {
            return emptyMap()
        }
        return runCatching {
            @Suppress("UNCHECKED_CAST")
            objectMapper.readValue(raw, Map::class.java) as Map<String, Any?>
        }.getOrElse {
            logger.debug("input_schema 解析失败，使用空 schema: error={}", it.message)
            emptyMap()
        }
    }

    private fun jsonRpcResult(id: Any?, result: Map<String, Any?>): Map<String, Any?> =
        mapOf(
            "jsonrpc" to "2.0",
            "id" to id,
            "result" to result
        )

    private fun jsonRpcError(id: Any?, code: Int, message: String): Map<String, Any?> =
        mapOf(
            "jsonrpc" to "2.0",
            "id" to id,
            "error" to mapOf("code" to code, "message" to message)
        )
}
