package net.uiam.authn.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.req.TemplateInstantiateReq
import net.uiam.authn.domain.resp.AppTemplateResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.domain.resp.TemplateCheck
import net.uiam.authn.domain.resp.TemplateVerifyResp
import net.uiam.authn.service.IAppTemplateService
import net.uiam.core.context.UserContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * [AppTemplateController] 单元测试。
 *
 * 风格照 [UserApplicationControllerTest]：直接构造控制器、mock 协作对象、直接调用方法
 * （原生 Mockito，无 mockito-kotlin）。控制器是薄层：
 * - 三端点委托 [IAppTemplateService]；
 * - `instantiate` 负责把 [UserContext.requireTenantId] 解析为 service 的 tenantId 字符串入参，
 *   上下文缺失时快速失败且不触达 service；
 * - 目录列表透传（含停用占位模板，enabled=false 由服务层给出）。
 */
class AppTemplateControllerTest {

    private val appTemplateService: IAppTemplateService = mock(IAppTemplateService::class.java)

    private val controller = AppTemplateController(appTemplateService)

    private val req = TemplateInstantiateReq(
        name = "巡检工作台",
        config = mapOf("domain" to "https://gitlab.example.com")
    )

    @BeforeEach
    fun setUp() {
        UserContext.clear()
    }

    @AfterEach
    fun tearDown() {
        UserContext.clear()
    }

    private fun template(code: String, enabled: Boolean): AppTemplateResp = AppTemplateResp(
        code = code,
        name = "Template $code",
        category = "standard",
        protocol = "OIDC",
        sortOrder = 10,
        enabled = enabled,
    )

    /** Mockito 匹配器对 Kotlin 非空参数返回 null，须用 `?:` 兜底（同 UserApplicationControllerTest 惯例） */
    private fun anyStringSafe(): String = org.mockito.ArgumentMatchers.anyString() ?: ""

    private fun anyReqSafe(): TemplateInstantiateReq =
        org.mockito.ArgumentMatchers.any(TemplateInstantiateReq::class.java) ?: req

    // ================================ listTemplates ================================

    @Test
    fun `listTemplates delegates to service and passes catalog through`() {
        val catalog = listOf(
            template("gitlab", enabled = true),
            template("confluence-dc", enabled = false),
        )
        `when`(appTemplateService.listTemplates()).thenReturn(catalog)

        val result = controller.listTemplates()

        assertEquals(catalog, result.data, "目录透传：停用占位模板（enabled=false）由服务层目录给出")
        assertEquals(2, result.data.size)
        assertTrue(result.data.any { !it.enabled }, "目录须包含停用占位模板")
        verify(appTemplateService).listTemplates()
    }

    @Test
    fun `listTemplates returns empty list when catalog is empty`() {
        `when`(appTemplateService.listTemplates()).thenReturn(emptyList())

        val result = controller.listTemplates()

        assertTrue(result.data.isEmpty())
    }

    // ================================ instantiate ================================

    @Test
    fun `instantiate resolves tenant from UserContext and delegates to service`() {
        UserContext.set(UserContext(tenantId = 10L))
        val secretResp = ApplicationSecretResp(id = "app-uuid", clientId = "client-x", clientSecret = "plain-secret")
        `when`(appTemplateService.instantiate("10", "gitlab", req)).thenReturn(secretResp)

        val result = controller.instantiateFromTemplate("gitlab", req)

        assertSame(secretResp, result, "一次性密钥响应透传自 service")
        verify(appTemplateService).instantiate("10", "gitlab", req)
    }

    @Test
    fun `instantiate fails fast when tenant context missing`() {
        // R18 第二波：UserContext.requireTenantId 换接 throwError，缺失租户上下文 → 401 problem+json
        val ex = assertThrows<ProblemException> { controller.instantiateFromTemplate("gitlab", req) }
        assertEquals(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED.problemCode, ex.code)

        verify(appTemplateService, never()).instantiate(anyStringSafe(), anyStringSafe(), anyReqSafe())
    }

    // ================================ verify ================================

    @Test
    fun `verify delegates config to service`() {
        val verifyResp = TemplateVerifyResp(
            ok = true,
            checks = listOf(TemplateCheck(name = "connection", ok = true, message = null))
        )
        `when`(appTemplateService.verifyConfig("gitlab", req)).thenReturn(verifyResp)

        val result = controller.verifyTemplate("gitlab", req)

        assertSame(verifyResp, result)
        verify(appTemplateService).verifyConfig("gitlab", req)
    }
}
