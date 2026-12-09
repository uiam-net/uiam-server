package net.uiam.agent.decision

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.http.MediaType
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import tools.jackson.databind.PropertyNamingStrategies
import tools.jackson.databind.json.JsonMapper

/**
 * [ProgrammaticDecisionController] 测试（Task 9 mandate header）。
 *
 * standalone MockMvc + Mockito mock [ProgrammaticDecisionService]（open class）：
 * 只验证 HTTP 映射层——`X-Uiam-Mandate-Token` 请求头在 body 未携带 mandate_token
 * 时兜底注入、body 值仍然优先；决策语义由 ProgrammaticDecisionAndCallbackTest 覆盖。
 *
 * 线上 JSON 为全局 SNAKE_CASE 命名策略（application.yml），standalone MockMvc
 * 用同策略的 Jackson 3 [JsonMapper] 挂载转换器复现真实 wire 形态。
 */
class ProgrammaticDecisionControllerTest {

    /** 每个用例设置 stub 结果并记录入参（避免 Kotlin×Mockito matcher 纠缠）。 */
    private var lastReq: ProgrammaticDecisionReq? = null
    private var stubResp = ProgrammaticDecisionResp(
        decisionId = "0198c0a2-0000-7000-8000-000000000009",
        allowed = true,
        decision = "ALLOW"
    )

    private val service: ProgrammaticDecisionService = Mockito.mock(
        ProgrammaticDecisionService::class.java,
        Mockito.withSettings().defaultAnswer { invocation ->
            lastReq = invocation.getArgument(0)
            stubResp
        }
    )

    private fun mockMvc(): MockMvc {
        val snakeConverter = JacksonJsonHttpMessageConverter(
            JsonMapper.builder().propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
        )
        return MockMvcBuilders.standaloneSetup(ProgrammaticDecisionController(service))
            .setMessageConverters(snakeConverter)
            .build()
    }

    @Test
    fun `X-Uiam-Mandate-Token header is used when the body carries no mandate`() {
        mockMvc().perform(
            post("/v1/authz/decisions")
                .contentType(MediaType.APPLICATION_JSON)
                .header("X-Uiam-Mandate-Token", "mnd_hdr")
                .content("""{"tool":{"name":"dynamic_erp_refund"},"action_args":{"amount":100}}""")
        ).andExpect(status().isOk)
            .andExpect(jsonPath("$.decision").value("ALLOW"))

        val captured = requireNotNull(lastReq) { "决策请求未被触达" }
        assertEquals("mnd_hdr", captured.mandateToken)
        assertEquals("dynamic_erp_refund", captured.tool.name)
    }

    @Test
    fun `body mandate token still wins over the header`() {
        mockMvc().perform(
            post("/v1/authz/decisions")
                .contentType(MediaType.APPLICATION_JSON)
                .header("X-Uiam-Mandate-Token", "mnd_hdr")
                .content("""{"tool":{"name":"dynamic_erp_refund"},"mandate_token":"mnd_body"}""")
        ).andExpect(status().isOk)

        assertEquals("mnd_body", requireNotNull(lastReq).mandateToken)
    }

    @Test
    fun `no mandate anywhere keeps body untouched`() {
        mockMvc().perform(
            post("/v1/authz/decisions")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"tool":{"name":"dynamic_kb_query"}}""")
        ).andExpect(status().isOk)

        val captured = requireNotNull(lastReq)
        assertEquals(null, captured.mandateToken)
    }
}
