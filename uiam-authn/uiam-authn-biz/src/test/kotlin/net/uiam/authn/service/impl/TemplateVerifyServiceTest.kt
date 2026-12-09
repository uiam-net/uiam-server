package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.entity.AppTemplateEntity
import java.net.http.HttpResponse

/**
 * [TemplateVerifyService] 单元测试（app-protocol-adapter Task 8）。
 *
 * 核心契约：
 * - HTTP 只依赖注入的 [TemplateHttpFetcher]（测试不发真实网络请求）；
 * - OIDC：`GET {domain}/.well-known/openid-configuration`（domain 尾斜杠 trim、无 scheme 自动补
 *   `https://`），200 + JSON 含 issuer/authorization_endpoint/token_endpoint 才通过；
 * - HEADER：`GET {domain}` 200-399 通过；LINK：default_paths.launchUrl 用 config 渲染后探测
 *   （与 T5 同一份渲染逻辑），占位未渲染 → 直接失败、不探测；
 * - SAML：ok=false「后续版本提供」；缺失/非法 domain → 该 check 失败、不抛；
 * - 超时/连接失败/非 2xx-3xx 全部归 check(ok=false, message=摘要)，整体不抛；
 * - 整体 ok = 全部 checks ok。
 */
class TemplateVerifyServiceTest {

    private val requestedUrls = mutableListOf<String>()

    /** Mockito 打桩 java.net.http.HttpResponse（接口，可直接 mock） */
    @Suppress("UNCHECKED_CAST")
    private fun httpResponse(status: Int, body: String = ""): HttpResponse<String> {
        val resp = mock(HttpResponse::class.java) as HttpResponse<String>
        `when`(resp.statusCode()).thenReturn(status)
        `when`(resp.body()).thenReturn(body)
        return resp
    }

    private fun service(responder: (String) -> HttpResponse<String>): TemplateVerifyService =
        TemplateVerifyService(fetch = { url ->
            requestedUrls += url
            responder(url)
        })

    private fun template(
        protocol: String,
        defaultPaths: String? = null,
        code: String = "tpl",
    ): AppTemplateEntity = AppTemplateEntity(
        code = code,
        name = "TPL",
        category = "standard",
        protocol = protocol,
        defaultPaths = defaultPaths
    )

    private fun discoveryJson(issuer: String = "https://gitlab.example.com") =
        """{"issuer":"$issuer",""" +
            """"authorization_endpoint":"https://gitlab.example.com/oauth/authorize",""" +
            """"token_endpoint":"https://gitlab.example.com/oauth/token"}"""

    // ----------------------------------------------------------------------
    // OIDC — discovery 探测
    // ----------------------------------------------------------------------

    @Test
    fun `oidc discovery success passes with normalized discovery url`() {
        requestedUrls.clear()
        val svc = service { httpResponse(200, discoveryJson()) }

        val resp = svc.verify(template("OIDC"), config = mapOf("domain" to "gitlab.example.com/"))

        assertTrue(resp.ok, "discovery 通过时整体 ok=true; checks=${resp.checks}")
        assertEquals(1, resp.checks.size, "每项探测产出一条 check")
        assertTrue(resp.checks[0].ok)
        assertEquals(
            "https://gitlab.example.com/.well-known/openid-configuration",
            requestedUrls.single(),
            "domain 无 scheme 自动补 https:// 且 trim 尾斜杠"
        )
    }

    @Test
    fun `oidc discovery missing issuer fails the check without throwing`() {
        val bodyWithoutIssuer =
            """{"authorization_endpoint":"https://gitlab.example.com/oauth/authorize",""" +
                """"token_endpoint":"https://gitlab.example.com/oauth/token"}"""
        val svc = service { httpResponse(200, bodyWithoutIssuer) }

        val resp = svc.verify(template("OIDC"), config = mapOf("domain" to "https://gitlab.example.com"))

        assertFalse(resp.ok)
        assertFalse(resp.checks[0].ok)
        assertTrue(
            resp.checks[0].message!!.contains("issuer"),
            "失败信息必须指明缺失字段; message=${resp.checks[0].message}"
        )
    }

    @Test
    fun `oidc discovery non-200 fails the check`() {
        val svc = service { httpResponse(500, discoveryJson()) }

        val resp = svc.verify(template("OIDC"), config = mapOf("domain" to "https://gitlab.example.com"))

        assertFalse(resp.ok, "非 200 的 discovery 响应必须失败")
        assertFalse(resp.checks[0].ok)
    }

    // ----------------------------------------------------------------------
    // URL 来源 — domain 缺失/非法（Addendum 1）
    // ----------------------------------------------------------------------

    @Test
    fun `missing domain fails the check without probing`() {
        requestedUrls.clear()
        val svc = service { httpResponse(200, discoveryJson()) }

        val resp = svc.verify(template("OIDC"), config = emptyMap())

        assertFalse(resp.ok)
        assertFalse(resp.checks[0].ok)
        assertTrue(requestedUrls.isEmpty(), "domain 缺失时不得发起探测")
    }

    @Test
    fun `invalid domain fails the check without throwing`() {
        requestedUrls.clear()
        val svc = service { httpResponse(200, discoveryJson()) }

        val resp = svc.verify(template("OIDC"), config = mapOf("domain" to "not a url"))

        assertFalse(resp.ok)
        assertFalse(resp.checks[0].ok)
        assertTrue(requestedUrls.isEmpty(), "domain 非法时不得发起探测")
    }

    // ----------------------------------------------------------------------
    // HEADER — domain 可达性探测
    // ----------------------------------------------------------------------

    @Test
    fun `header protocol probes domain root and accepts 3xx`() {
        requestedUrls.clear()
        val svc = service { httpResponse(302) }

        val resp = svc.verify(template("HEADER"), config = mapOf("domain" to "https://gateway.example.com"))

        assertTrue(resp.ok, "HEADER 探测 200-399 即通过; checks=${resp.checks}")
        assertEquals("https://gateway.example.com", requestedUrls.single())
    }

    // ----------------------------------------------------------------------
    // LINK — launchUrl 渲染后探测（Addendum 1：复用 T5 渲染逻辑）
    // ----------------------------------------------------------------------

    @Test
    fun `link template probes rendered launch url and passes on 200`() {
        requestedUrls.clear()
        val svc = service { httpResponse(200) }

        val resp = svc.verify(
            template("LINK", defaultPaths = """{"launchUrl":"{workbenchUrl}"}""", code = "feishu"),
            config = mapOf("workbenchUrl" to "https://xxx.feishu.cn/app/1")
        )

        assertTrue(resp.ok, "launchUrl 渲染并可达时整体 ok=true; checks=${resp.checks}")
        assertEquals(
            "https://xxx.feishu.cn/app/1",
            requestedUrls.single(),
            "LINK 用 default_paths.launchUrl 渲染结果探测，不用 config.domain"
        )
    }

    @Test
    fun `link template with unfilled placeholder fails without probing`() {
        requestedUrls.clear()
        val svc = service { httpResponse(200) }

        val resp = svc.verify(
            template("LINK", defaultPaths = """{"launchUrl":"{workbenchUrl}"}""", code = "feishu"),
            config = emptyMap()
        )

        assertFalse(resp.ok, "占位符未渲染（workbenchUrl 缺失）必须失败")
        assertFalse(resp.checks[0].ok)
        assertTrue(requestedUrls.isEmpty(), "URL 未就绪时不得发起探测")
    }

    @Test
    fun `link template without launchUrl path fails without probing`() {
        requestedUrls.clear()
        val svc = service { httpResponse(200) }

        val resp = svc.verify(template("LINK", defaultPaths = null), config = mapOf("workbenchUrl" to "https://w.example.com"))

        assertFalse(resp.ok, "LINK 模板无 default_paths.launchUrl 时必须失败")
        assertTrue(requestedUrls.isEmpty())
    }

    // ----------------------------------------------------------------------
    // 网络异常 — check(ok=false, message=摘要)，整体不抛（Addendum 4）
    // ----------------------------------------------------------------------

    @Test
    fun `timeout exception becomes failing check and never throws`() {
        val svc = service { throw java.net.http.HttpTimeoutException("request timed out") }

        val resp = svc.verify(template("OIDC"), config = mapOf("domain" to "https://gitlab.example.com"))

        assertFalse(resp.ok)
        assertFalse(resp.checks[0].ok)
        assertTrue(
            resp.checks[0].message!!.contains("timed out"),
            "check message 必须携带异常摘要; message=${resp.checks[0].message}"
        )
    }

    // ----------------------------------------------------------------------
    // SAML — P2 提供
    // ----------------------------------------------------------------------

    @Test
    fun `saml returns pending check without probing`() {
        requestedUrls.clear()
        val svc = service { httpResponse(200) }

        val resp = svc.verify(template("SAML"), config = mapOf("domain" to "https://confluence.example.com"))

        assertFalse(resp.ok, "SAML 探测 P2 提供，固定 ok=false")
        assertEquals(1, resp.checks.size)
        assertFalse(resp.checks[0].ok)
        assertTrue(resp.checks[0].message!!.contains("后续版本"), "message=${resp.checks[0].message}")
        assertTrue(requestedUrls.isEmpty(), "SAML 不发起网络探测")
    }
}
