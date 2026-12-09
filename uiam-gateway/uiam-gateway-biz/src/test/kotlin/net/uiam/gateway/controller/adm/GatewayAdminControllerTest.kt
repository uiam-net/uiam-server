package net.uiam.gateway.controller.adm

import org.springframework.http.MediaType
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.gateway.GatewayAdapterRegistry
import net.uiam.gateway.api.GatewayAdapter
import net.uiam.gateway.api.GatewayCapability
import net.uiam.gateway.api.GatewayConfigInput
import net.uiam.gateway.api.GatewayConfigDocument
import net.uiam.gateway.api.GatewayConfigResult
import tools.jackson.databind.json.JsonMapper
import kotlin.test.Test
import kotlin.test.assertEquals

class GatewayAdminControllerTest {

    private val fake = object : GatewayAdapter {
        override val id = "fakegw"
        override val displayName = "Fake Gateway"
        override val version = "1.2.3"
        override fun capabilities() = setOf(GatewayCapability.ROUTE_PLUGIN_CONFIG)
        override fun generateConfig(input: GatewayConfigInput) = GatewayConfigResult(
            adapterId = id, format = "yaml",
            documents = listOf(GatewayConfigDocument("route-demo", "route:\n  name: \"demo\"\n")),
            notes = listOf("n1"),
        )
    }

    /** 生成过程抛非受检异常的适配器——验证未预期失败冒泡到统一出口（500 internal，不泄漏文案）。 */
    private val failing = object : GatewayAdapter {
        override val id = "boomgw"
        override val displayName = "Boom Gateway"
        override val version = "0.0.0"
        override fun capabilities() = setOf(GatewayCapability.ROUTE_PLUGIN_CONFIG)
        override fun generateConfig(input: GatewayConfigInput): GatewayConfigResult =
            throw RuntimeException("adapter exploded")
    }

    /** 前置条件失败以 IAE 表达的适配器——验证控制器翻译成 400 validation_error。 */
    private val invalidInput = object : GatewayAdapter {
        override val id = "iaegw"
        override val displayName = "IAE Gateway"
        override val version = "0.0.0"
        override fun capabilities() = setOf(GatewayCapability.ROUTE_PLUGIN_CONFIG)
        override fun generateConfig(input: GatewayConfigInput): GatewayConfigResult =
            throw IllegalArgumentException("路由名重复: [a]")
    }

    // standalone MockMvc 的 Jackson 没有生产环境的 SNAKE_CASE 命名策略，这里的请求体用 camelCase；
    // 真实 wire（decision_endpoint_url / upstream_service …）由 E2E `gateway config generation errors are problem json` 覆盖
    private val mapper = JsonMapper.builder().findAndAddModules().build()
    private val mockMvc = MockMvcBuilders.standaloneSetup(
        GatewayAdminController(GatewayAdapterRegistry(listOf(fake)))
    ).build()

    // 错误契约 mockMvc：挂统一出口（problem+json 唯一错误形态），不装其它 advice
    private val errorMockMvc = MockMvcBuilders.standaloneSetup(
        GatewayAdminController(GatewayAdapterRegistry(listOf(failing, invalidInput)))
    ).setControllerAdvice(tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice()).build()

    init {
        // ProblemRegistry 未注册业务码时出口兜底 502；standalone 下显式全量注册
        net.uiam.core.exception.UiamProblemCodes.registerAll()
    }

    @Test
    fun `list adapters returns metadata without snowflake ids`() {
        val response = mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/admv1/gateway-adapters"))
            .andReturn().response
        assertEquals(200, response.status)
        // 列表一律 PageResult 信封（REST 标准 R2 §六.2）
        val body = mapper.readValue(response.contentAsString, Map::class.java)
        @Suppress("UNCHECKED_CAST")
        val items = body["data"] as List<Map<String, Any?>>
        val first = items.first()
        assertEquals("fakegw", first["id"])
        assertEquals(listOf("ROUTE_PLUGIN_CONFIG"), first["capabilities"])
        // 裸大整数（雪花 Long 数值）不得出现在响应值中——仅查 "Long" 字样不够
        org.junit.jupiter.api.Assertions.assertFalse(
            Regex("\"[^\"]*\"\\s*:\\s*\\d{10,}").containsMatchIn(response.contentAsString),
            "响应含雪花 Long 数值"
        )
    }

    @Test
    fun `generate config returns documents and notes`() {
        val req = mapOf(
            "decisionEndpointUrl" to "http://uiam:8081/v1/decisions",
            "issuerUrl" to "http://localhost:8081",
            "jwksUri" to "http://localhost:8081/oidc/jwks",
            "routes" to listOf(
                mapOf(
                    "name" to "mcp-demo", "pathPrefix" to "/mcp-demo",
                    "upstreamService" to "mcp-demo-backend", "upstreamPort" to 80,
                    "resourceIndicator" to "orders-mcp", "toolLevelDecision" to true,
                )
            ),
        )
        val response = mockMvc.perform(
            org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                .post("/admv1/gateway-adapters/fakegw/generate-config")
                .contentType(MediaType.APPLICATION_JSON)
                .content(mapper.writeValueAsString(req))
        ).andReturn().response
        assertEquals(200, response.status)
        assertTrue(response.contentAsString.contains("route-demo"))
        assertTrue(response.contentAsString.contains("n1"))
    }

    /** 错误分支共用的合法请求体（@Valid 校验先于控制器执行，body 不合法会在校验层直接 400 掩盖被测行为）。 */
    private fun validReq() = mapOf(
        "decisionEndpointUrl" to "http://uiam:8081/v1/decisions",
        "issuerUrl" to "http://localhost:8081",
        "jwksUri" to "http://localhost:8081/oidc/jwks",
        "routes" to listOf(
            mapOf(
                "name" to "mcp-demo", "pathPrefix" to "/mcp-demo",
                "upstreamService" to "mcp-demo-backend", "upstreamPort" to 80,
                "resourceIndicator" to "orders-mcp", "toolLevelDecision" to true,
            )
        ),
    )

    private fun postError(adapterId: String) = errorMockMvc.perform(
        org.springframework.test.web.servlet.request.MockMvcRequestBuilders
            .post("/admv1/gateway-adapters/$adapterId/generate-config")
            .contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(validReq()))
    ).andReturn().response

    @Test
    fun `unknown adapter id maps to 404 resource_not_found problem json`() {
        val response = postError("nope")
        assertEquals(404, response.status)
        assertEquals("application/problem+json", response.contentType)
        val body = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("resource_not_found", body["code"])
        assertTrue(response.contentAsString.contains("网关适配器不存在"))
    }

    @Test
    fun `unexpected adapter failure surfaces as 500 internal problem json without leaking message`() {
        val response = postError("boomgw")
        assertEquals(500, response.status)
        assertEquals("application/problem+json", response.contentType)
        val body = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("internal", body["code"])
        // 统一出口不把内部异常文案带回给管理台
        org.junit.jupiter.api.Assertions.assertFalse(
            response.contentAsString.contains("adapter exploded"),
            "内部异常文案不得出现在响应体"
        )
    }

    @Test
    fun `adapter precondition failure translates to 400 validation_error`() {
        val response = postError("iaegw")
        assertEquals(400, response.status)
        assertEquals("application/problem+json", response.contentType)
        val body = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("validation_error", body["code"])
        val detail = body["detail"]?.toString() ?: ""
        org.junit.jupiter.api.Assertions.assertTrue(
            detail.contains("路由名重复"),
            "detail 应包含适配器 IAE 文案，实际: $detail"
        )
    }

    @Test
    fun `semantically invalid input is rejected 400 by bean validation`() {
        // 评审修复覆盖：语义非法输入必须在 @Valid 层挡成 400，
        // 而不是漏进适配器由 requireNotNull(uri.host) 变成 500
        fun body(decisionEndpointUrl: String? = null, port: Int = 80, pathPrefix: String = "/mcp-demo") =
            mapOf(
                "decisionEndpointUrl" to (decisionEndpointUrl ?: "http://uiam:8081/v1/decisions"),
                "issuerUrl" to "http://localhost:8081",
                "jwksUri" to "http://localhost:8081/oidc/jwks",
                "routes" to listOf(
                    mapOf(
                        "name" to "mcp-demo", "pathPrefix" to pathPrefix,
                        "upstreamService" to "mcp-demo-backend", "upstreamPort" to port,
                        "resourceIndicator" to "orders-mcp", "toolLevelDecision" to true,
                    )
                ),
            )

        fun perform(payload: Map<String, Any>) = mockMvc.perform(
            org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                .post("/admv1/gateway-adapters/fakegw/generate-config")
                .contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(payload))
        ).andReturn().response

        // 非 http(s) scheme
        assertEquals(400, perform(body(decisionEndpointUrl = "ftp://x")).status)
        // 缺 host（历史上的 500 根因）
        assertEquals(400, perform(body(decisionEndpointUrl = "http:///v1/decisions")).status)
        // 路径不是 /v1/decisions 结尾
        assertEquals(400, perform(body(decisionEndpointUrl = "http://uiam:8081/other/path")).status)
        // 端口越界
        assertEquals(400, perform(body(port = 70000)).status)
        // pathPrefix 不以 "/" 开头
        assertEquals(400, perform(body(pathPrefix = "mcp-demo")).status)
        // 合法输入仍放行（防校验过紧）
        assertEquals(200, perform(body()).status)
    }

    private fun assertTrue(cond: Boolean) = org.junit.jupiter.api.Assertions.assertTrue(cond)
}
