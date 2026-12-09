package net.uiam.agent.controller.gateway

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.http.MediaType
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.header
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.agent.security.DecisionProperties
import net.uiam.agent.service.decision.DecisionInput
import net.uiam.agent.service.decision.DecisionResult
import net.uiam.agent.service.decision.DecisionService

/**
 * [DecisionController] 测试（spec §5 ext_authz HTTP 契约）。
 *
 * MockMvc standalone + Mockito mock [DecisionService]（open class）：
 * 只验证 HTTP 映射层——状态码即决策（200 allow / 401·403 deny / 404 配置下线 /
 * 500 fail-closed）、注入头透传、deny body 形态（error 固定 permission_denied）。
 * 决策流水线语义由 DecisionServiceTest 覆盖。
 *
 * 说明：stub/verify 均用精确 [DecisionInput]（data class 相等）而非 `any()` 匹配器——
 * Mockito 新版 `any()` 可空标注与 Kotlin 非空参数冲突；精确实例同时断言网关头 →
 * DecisionInput 的映射（缺省值 "/"、"GET" 由 headers 缺席场景保证，见 inputFor 默认值）。
 */
@DisplayName("DecisionController - ext_authz 契约")
class DecisionControllerTest {

    /** 每个用例设置 stub 结果/异常；default answer 记录入参供断言（避免 Kotlin×Mockito matcher 纠缠）。 */
    private var stubbedResult: DecisionResult? = null
    private var stubbedError: RuntimeException? = null
    private var lastInput: DecisionInput? = null

    private val service: DecisionService = Mockito.mock(
        DecisionService::class.java,
        Mockito.withSettings().defaultAnswer { invocation ->
            lastInput = invocation.getArgument(0)
            stubbedError?.let { throw it }
            stubbedResult ?: error("test bug: no stub result set")
        }
    )

    private fun mockMvc(enabled: Boolean = true): MockMvc = MockMvcBuilders.standaloneSetup(
        DecisionController(service, DecisionProperties().apply { this.enabled = enabled })
    ).build()

    private val rpcBody = """{"jsonrpc":"2.0","method":"tools/call","id":1}"""

    /** 网关请求头 → DecisionInput 的期望映射（与 decisionRequest() 一一对应）。 */
    private fun inputFor() = DecisionInput(
        originalPath = "/mcp/orders",
        originalMethod = "POST",
        resourceHeader = "orders-mcp",
        body = rpcBody
    )

    private fun decisionRequest(body: String? = rpcBody) =
        post("/v1/decisions")
            .header("x-envoy-original-path", "/mcp/orders")
            .header("x-envoy-original-method", "POST")
            .header("x-uiam-resource", "orders-mcp")
            .apply {
                if (body != null) {
                    content(body)
                    contentType(MediaType.APPLICATION_JSON)
                }
            }

    /** allow 结果：注入头齐全（x-uiam-*，UUID-only）。 */
    private fun allowResult() = DecisionResult(
        decisionId = "0198c0a2-0000-7000-8000-000000000001",
        allowed = true,
        httpStatus = 200,
        reason = null,
        tool = "search_orders",
        injectHeaders = mapOf(
            "x-uiam-decision-id" to "0198c0a2-0000-7000-8000-000000000001",
            "x-uiam-tenant" to "tenant-uuid-1",
            "x-uiam-subject" to "sub-uuid-1",
            "x-uiam-principal-type" to "machine",
            "x-uiam-actor" to "actor-uuid-1",
            "x-uiam-act-chain" to """{"sub":"actor-uuid-1"}"""
        )
    )

    /** deny 结果：只带 decision-id 头。 */
    private fun denyResult(status: Int = 403) = DecisionResult(
        decisionId = "0198c0a2-0000-7000-8000-000000000002",
        allowed = false,
        httpStatus = status,
        reason = "PERMISSION_DENIED",
        tool = "search_orders",
        injectHeaders = mapOf("x-uiam-decision-id" to "0198c0a2-0000-7000-8000-000000000002")
    )

    @Test
    fun `allow maps to 200 with injected headers`() {
        stubbedResult = allowResult()

        mockMvc().perform(decisionRequest())
            .andExpect(status().isOk)
            // 全部 x-uiam-* 注入头原样出现在响应头
            .andExpect(header().string("x-uiam-decision-id", "0198c0a2-0000-7000-8000-000000000001"))
            .andExpect(header().string("x-uiam-tenant", "tenant-uuid-1"))
            .andExpect(header().string("x-uiam-subject", "sub-uuid-1"))
            .andExpect(header().string("x-uiam-principal-type", "machine"))
            .andExpect(header().string("x-uiam-actor", "actor-uuid-1"))
            .andExpect(header().string("x-uiam-act-chain", """{"sub":"actor-uuid-1"}"""))
            // allow body 只有 decision_id
            .andExpect(jsonPath("$.decision_id").value("0198c0a2-0000-7000-8000-000000000001"))

        // 网关头/原文 body 精确透传 DecisionService（data class 相等断言）
        assertEquals(inputFor(), lastInput)
    }

    @Test
    fun `deny maps to status and reason body`() {
        stubbedResult = denyResult()

        mockMvc().perform(decisionRequest())
            .andExpect(status().isForbidden)
            // deny 也带 decision-id 头
            .andExpect(header().string("x-uiam-decision-id", "0198c0a2-0000-7000-8000-000000000002"))
            // body 固定 error=permission_denied（401 时亦然，spec §5.3）
            .andExpect(jsonPath("$.error").value("permission_denied"))
            .andExpect(jsonPath("$.reason").value("PERMISSION_DENIED"))
            .andExpect(jsonPath("$.decision_id").value("0198c0a2-0000-7000-8000-000000000002"))
            .andExpect(jsonPath("$.tool").value("search_orders"))
    }

    @Test
    fun `service exception fails closed with 500`() {
        stubbedError = RuntimeException("boom")

        mockMvc().perform(decisionRequest())
            .andExpect(status().isInternalServerError)
            .andExpect(jsonPath("$.error").value("internal_error"))
            .andExpect(jsonPath("$.reason").value("INTERNAL_ERROR"))
    }

    @Test
    fun `disabled property yields 404`() {
        mockMvc(enabled = false).perform(decisionRequest())
            .andExpect(status().isNotFound)

        // 配置下线：决策服务不得被触达
        Mockito.verifyNoInteractions(service)
    }

    @Test
    fun `missing gateway headers fall back to slash and get`() {
        stubbedResult = allowResult()

        // 不带任何网关头、不带 body → 默认 "/"、"GET"、null resource/body
        mockMvc().perform(post("/v1/decisions"))
            .andExpect(status().isOk)

        assertEquals(
            DecisionInput(originalPath = "/", originalMethod = "GET", resourceHeader = null, body = null),
            lastInput
        )
    }
}
