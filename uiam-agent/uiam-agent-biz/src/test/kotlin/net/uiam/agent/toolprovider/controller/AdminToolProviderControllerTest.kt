package net.uiam.agent.toolprovider.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.agent.toolprovider.ToolProviderAdminService
import net.uiam.agent.toolprovider.domain.resp.ToolProviderResp
import net.uiam.agent.toolprovider.domain.resp.ToolProviderToolResp
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tools.jackson.databind.PropertyNamingStrategies
import tools.jackson.databind.json.JsonMapper

/**
 * [AdminToolProviderController] HTTP 绑定测试（UTIS v1）。
 *
 * standalone MockMvc + Mockito mock [ToolProviderAdminService]（open class）：
 * 验证 `/admv1/tool-providers` 查询参数按工作区 REST 规范绑定为 snake_case
 * （`provider_type` 与单字参数 `q`/`sort`/`page`/`size`），业务查询逻辑由
 * `ToolProviderAdminServiceTest` 覆盖。
 */
@DisplayName("AdminToolProviderController - 查询参数绑定")
class AdminToolProviderControllerTest {

    private data class PageCall(
        val tenantId: Long,
        val q: String?,
        val providerType: String?,
        val pageNum: Long,
        val pageSize: Long,
        val sort: String?,
    )

    private data class PageToolsCall(
        val tenantId: Long,
        val providerUuid: String,
        val q: String?,
        val category: String?,
        val syncStatus: String?,
        val pageNum: Long,
        val pageSize: Long,
    )

    private var lastPageCall: PageCall? = null
    private var lastPageToolsCall: PageToolsCall? = null

    private val service: ToolProviderAdminService = Mockito.mock(
        ToolProviderAdminService::class.java,
        Mockito.withSettings().defaultAnswer { invocation ->
            when (invocation.method.name) {
                "page" -> {
                    lastPageCall = PageCall(
                        tenantId = invocation.getArgument(0),
                        q = invocation.getArgument(1),
                        providerType = invocation.getArgument(2),
                        pageNum = invocation.getArgument(3),
                        pageSize = invocation.getArgument(4),
                        sort = invocation.getArgument(5),
                    )
                    PageResult.of(emptyList<ToolProviderResp>(), 0L, 1L, 20L)
                }
                "pageTools" -> {
                    lastPageToolsCall = PageToolsCall(
                        tenantId = invocation.getArgument(0),
                        providerUuid = invocation.getArgument(1),
                        q = invocation.getArgument(2),
                        category = invocation.getArgument(3),
                        syncStatus = invocation.getArgument(4),
                        pageNum = invocation.getArgument(5),
                        pageSize = invocation.getArgument(6),
                    )
                    PageResult.of(
                        listOf(
                            ToolProviderToolResp(
                                uuid = "tool-uuid-1",
                                name = "acme.rest.leads",
                                localName = "rest.leads",
                                displayName = "REST leads",
                                category = "rest_api",
                                riskLevel = "write",
                                dataClassification = "INTERNAL",
                                defaultObligations = mapOf("mask_fields" to listOf("phone")),
                                syncStatus = "active",
                                status = 1,
                            )
                        ),
                        1L,
                        1L,
                        20L,
                    )
                }
                else -> error("unexpected invocation: ${invocation.method.name}")
            }
        }
    )

    private fun mockMvc(): MockMvc {
        val snakeConverter = JacksonJsonHttpMessageConverter(
            JsonMapper.builder().propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
        )
        return MockMvcBuilders.standaloneSetup(AdminToolProviderController(service))
            .setMessageConverters(snakeConverter)
            .build()
    }

    @BeforeEach
    fun setUp() {
        lastPageCall = null
        lastPageToolsCall = null
        RequestContext.setTenant(1L, "tenant-one")
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    @Test
    fun `binds snake_case provider_type query param to service providerType`() {
        mockMvc().perform(
            get("/admv1/tool-providers")
                .param("provider_type", "legacy_bridge")
        ).andExpect(status().isOk)
            .andExpect(jsonPath("$.data").isArray)

        val call = requireNotNull(lastPageCall) { "ToolProviderAdminService.page 未被调用" }
        assertEquals(1L, call.tenantId)
        assertEquals("legacy_bridge", call.providerType)
        assertNull(call.q)
        assertNull(call.sort)
    }

    @Test
    fun `binds q, provider_type, sort, page, and size query params together`() {
        mockMvc().perform(
            get("/admv1/tool-providers")
                .param("q", "erp")
                .param("provider_type", "native_dual_mode")
                .param("sort", "-created_at")
                .param("page", "2")
                .param("size", "15")
        ).andExpect(status().isOk)

        val call = requireNotNull(lastPageCall)
        assertEquals(1L, call.tenantId)
        assertEquals("erp", call.q)
        assertEquals("native_dual_mode", call.providerType)
        assertEquals("-created_at", call.sort)
        assertEquals(2L, call.pageNum)
        assertEquals(15L, call.pageSize)
    }

    @Test
    fun `ignores camelCase providerType query param`() {
        mockMvc().perform(
            get("/admv1/tool-providers")
                .param("providerType", "legacy_bridge")
        ).andExpect(status().isOk)

        val call = requireNotNull(lastPageCall)
        assertNull(call.providerType)
    }

    @Test
    fun `listTools binds snake_case sync_status and serializes snake_case tool response`() {
        mockMvc().perform(
            get("/admv1/tool-providers/tp-uuid-1/tools")
                .param("q", "leads")
                .param("category", "rest_api")
                .param("sync_status", "active")
                .param("page", "2")
                .param("size", "50")
        ).andExpect(status().isOk)
            .andExpect(jsonPath("$.data[0].uuid").value("tool-uuid-1"))
            .andExpect(jsonPath("$.data[0].local_name").value("rest.leads"))
            .andExpect(jsonPath("$.data[0].risk_level").value("write"))
            .andExpect(jsonPath("$.data[0].data_classification").value("INTERNAL"))
            .andExpect(jsonPath("$.data[0].sync_status").value("active"))
            .andExpect(jsonPath("$.data[0].default_obligations.mask_fields[0]").value("phone"))

        val call = requireNotNull(lastPageToolsCall)
        assertEquals(1L, call.tenantId)
        assertEquals("tp-uuid-1", call.providerUuid)
        assertEquals("leads", call.q)
        assertEquals("rest_api", call.category)
        assertEquals("active", call.syncStatus)
        assertEquals(2L, call.pageNum)
        assertEquals(50L, call.pageSize)
    }
}
