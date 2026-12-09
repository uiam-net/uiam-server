package net.uiam.core.controller.tenant

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.resp.TenantSettingsResp
import net.uiam.core.exception.UiamProblemCodes
import net.uiam.core.service.tenant.ITenantSettingsService
import tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice
import tools.jackson.databind.json.JsonMapper

/**
 * 租户统计端点错误契约（R18 统一错误出口收尾）：
 * - 租户设置缺失 → 404 problem+json `tenant_not_found`（不再 200 + success=false 假成功，
 *   避免管理台按 data 解析时 NPE）；
 * - 正常路径返回 200 + `{success:true, data:{...}}`（信封不变）。
 */
class TenantDashboardControllerTest {

    private val tenantSettingsService = mock(ITenantSettingsService::class.java)

    private val mapper = JsonMapper.builder().build()

    private val mockMvc = MockMvcBuilders.standaloneSetup(
        TenantDashboardController(tenantSettingsService)
    ).setControllerAdvice(UniExceptionControllerAdvice()).build()

    init {
        // standalone MockMvc 无容器装配：ProblemRegistry 显式全量注册（幂等）
        UiamProblemCodes.registerAll()
    }

    /** stats 读取 RequestContext（ThreadLocal）；MockMvc standalone 在调用线程同步执行，直接包住 perform。 */
    private fun performStats(): org.springframework.test.web.servlet.MvcResult {
        RequestContext.clear()
        try {
            RequestContext.setTenant(200L, "acme")
            RequestContext.setSpaceId(300L)
            return mockMvc.perform(get("/admv1/tenant/stats")).andReturn()
        } finally {
            RequestContext.clear()
        }
    }

    private fun settings() = TenantSettingsResp(
        id = "01980000-0000-7000-8000-00000000aa01",
        tenantId = "01980000-0000-7000-8000-000000000001",
        tenantName = "Acme",
        maxUsers = 100,
        maxSpaces = 10,
        usedUsers = 3,
        usedSpaces = 1,
        createdAt = "2026-01-01T00:00:00Z",
        updatedAt = "2026-01-02T00:00:00Z",
    )

    @Test
    fun `missing tenant settings maps to 404 tenant_not_found problem json`() {
        `when`(tenantSettingsService.getTenantSettings(200L)).thenReturn(null)

        val response = performStats().response
        assertEquals(404, response.status)
        assertEquals("application/problem+json", response.contentType)
        val body = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals("tenant_not_found", body["code"])
    }

    @Test
    fun `happy path keeps success envelope`() {
        `when`(tenantSettingsService.getTenantSettings(200L)).thenReturn(settings())

        val response = performStats().response
        assertEquals(200, response.status)
        val body = mapper.readValue(response.contentAsString, Map::class.java)
        assertEquals(true, body["success"])
        @Suppress("UNCHECKED_CAST")
        val data = body["data"] as Map<String, Any?>
        assertEquals("Acme", data["tenantName"])
        assertEquals(3, data["totalUsers"])
    }
}
