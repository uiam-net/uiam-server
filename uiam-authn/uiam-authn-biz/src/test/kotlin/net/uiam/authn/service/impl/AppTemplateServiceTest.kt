package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.anyString
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.entity.AppTemplateEntity
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.req.TemplateInstantiateReq
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.repository.AppTemplateRepository
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IApplicationAdminService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.net.http.HttpResponse

/**
 * [AppTemplateServiceImpl] 单元测试（app-protocol-adapter Task 3/5/8）。
 *
 * 核心契约：
 * - `instantiate` 以模板派生 [net.uiam.authn.domain.req.ApplicationCreateReq]
 *   （name 默认模板名、appType 按 config 或默认 WEB、redirectUris 取 config 显式值或由
 *   default_paths.redirectUri + config.domain 派生（占位未渲染/domain 缺失则不注册）、
 *   grantTypes/scopes 按模板 protocol 推导），透传 [ApplicationSecretResp]，
 *   并把创建出的应用回写 protocol/template_code（经 [ApplicationRepository]）；
 * - 模板不存在/停用 → `throwError` 业务异常，不触达 createApplication；
 * - `verifyConfig` 保留模板存在守卫，内部委托 [TemplateVerifyService] 真实连接探测
 *   （Task 8：此处用桩 fetcher 观察探测 URL 与结果透传）；
 * - `listTemplates` 映射目录实体，configSchema/defaultPaths 解析为 JsonNode（坏 JSON → null）。
 */
class AppTemplateServiceTest {

    private val templateRepository = mock(AppTemplateRepository::class.java)
    private val applicationAdminService = mock(IApplicationAdminService::class.java)
    private val applicationStore = mock(ApplicationRepository::class.java)

    /** verifyConfig 委托探测使用的桩 fetcher：记录探测 URL，默认返回合法 discovery 响应 */
    private val probedUrls = mutableListOf<String>()

    private var nextProbeResponse: () -> HttpResponse<String> = { httpResponse(200, DISCOVERY_JSON) }

    private val templateVerifyService = TemplateVerifyService(fetch = { url ->
        probedUrls += url
        nextProbeResponse()
    })

    private val service = AppTemplateServiceImpl(
        templateRepository = templateRepository,
        applicationAdminService = applicationAdminService,
        applicationStore = applicationStore,
        templateVerifyService = templateVerifyService
    )

    private fun template(
        code: String = "oidc-generic",
        protocol: String = "OIDC",
        enabled: Boolean = true,
        configSchema: String? = null,
        defaultPaths: String? = null,
    ): AppTemplateEntity = AppTemplateEntity(
        code = code,
        name = "Generic OIDC App",
        category = "standard",
        protocol = protocol,
        sortOrder = 3,
        enabled = enabled,
        configSchema = configSchema,
        defaultPaths = defaultPaths,
    )

    private fun secretResp(uuid: String = "created-app-uuid"): ApplicationSecretResp =
        ApplicationSecretResp(
            id = uuid,
            internalId = 42L,
            clientId = "generic-oidc-app-ab12cd34",
            name = "Generic OIDC App",
            clientSecret = "plaintext-secret"
        )

    /** Mockito 匹配器对 Kotlin 非空参数返回 null，须用 `?:` 兜底（同 ApplicationAdminLifecycleTest 惯例） */
    private fun dummyCreateReq(): net.uiam.authn.domain.req.ApplicationCreateReq =
        net.uiam.authn.domain.req.ApplicationCreateReq(
            code = "dummy",
            name = "dummy",
            description = null,
            appType = "WEB",
            logoUrl = null,
            homeUrl = null,
            privacyUrl = null,
            termsUrl = null
        )

    @Suppress("UNCHECKED_CAST")
    private fun httpResponse(status: Int, body: String = ""): HttpResponse<String> {
        val resp = mock(HttpResponse::class.java) as HttpResponse<String>
        `when`(resp.statusCode()).thenReturn(status)
        `when`(resp.body()).thenReturn(body)
        return resp
    }

    private companion object {
        private const val DISCOVERY_JSON =
            """{"issuer":"https://gitlab.example.com",""" +
                """"authorization_endpoint":"https://gitlab.example.com/oauth/authorize",""" +
                """"token_endpoint":"https://gitlab.example.com/oauth/token"}"""
    }

    private fun stubCreate(resp: ApplicationSecretResp) {
        `when`(
            applicationAdminService.createApplication(
                eq("10") ?: "10",
                any(net.uiam.authn.domain.req.ApplicationCreateReq::class.java) ?: dummyCreateReq()
            )
        ).thenReturn(resp)
    }

    private fun stubAppForProtocolUpdate(uuid: String = "created-app-uuid") {
        `when`(applicationStore.findAppByUuid(uuid)).thenReturn(
            ApplicationEntity(id = 42L, uuid = uuid, tenantId = 10L, clientId = "generic-oidc-app-ab12cd34")
        )
        `when`(
            applicationStore.updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())
        ).thenReturn(1)
    }

    private fun capturedCreateReq(): net.uiam.authn.domain.req.ApplicationCreateReq {
        val captor = ArgumentCaptor.forClass(net.uiam.authn.domain.req.ApplicationCreateReq::class.java)
        verify(applicationAdminService).createApplication(eq("10") ?: "10", captor.capture() ?: dummyCreateReq())
        return captor.value!!
    }

    private fun capturedUpdatedApp(): ApplicationEntity {
        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).updateApp(captor.capture() ?: ApplicationEntity())
        return captor.value!!
    }

    // ----------------------------------------------------------------------
    // instantiate — 模板守卫
    // ----------------------------------------------------------------------

    @Test
    fun `instantiate throws business exception when template does not exist`() {
        `when`(templateRepository.findByCode("nope")).thenReturn(null)

        val ex = assertThrows<ProblemException> {
            service.instantiate("10", "nope", TemplateInstantiateReq(name = null))
        }

        assertTrue(ex.message!!.contains("模板不存在"), "message=${ex.message}")
        verify(applicationAdminService, never()).createApplication(
            anyString(),
            any(net.uiam.authn.domain.req.ApplicationCreateReq::class.java) ?: dummyCreateReq()
        )
    }

    @Test
    fun `instantiate throws business exception when template is disabled`() {
        `when`(templateRepository.findByCode("oidc-generic")).thenReturn(template(enabled = false))

        assertThrows<ProblemException> {
            service.instantiate("10", "oidc-generic", TemplateInstantiateReq(name = null))
        }

        verify(applicationAdminService, never()).createApplication(
            anyString(),
            any(net.uiam.authn.domain.req.ApplicationCreateReq::class.java) ?: dummyCreateReq()
        )
    }

    // ----------------------------------------------------------------------
    // instantiate — OIDC 派生 + protocol/template_code 回写 + 透传
    // ----------------------------------------------------------------------

    @Test
    fun `instantiate derives OIDC request from template and links protocol to created app`() {
        `when`(templateRepository.findByCode("oidc-generic")).thenReturn(template())
        val resp = secretResp()
        stubCreate(resp)
        stubAppForProtocolUpdate()

        val result = service.instantiate(
            tenantId = "10",
            code = "oidc-generic",
            req = TemplateInstantiateReq(
                name = null,
                config = mapOf("redirectUri" to "https://app.example.com/callback")
            )
        )

        val createReq = capturedCreateReq()
        assertEquals("Generic OIDC App", createReq.name, "name 默认取模板名")
        assertEquals("WEB", createReq.appType, "appType 默认 WEB")
        assertEquals(
            listOf("https://app.example.com/callback"),
            createReq.redirectUris,
            "redirectUris 取 config.redirectUri"
        )
        assertEquals(
            listOf("authorization_code", "refresh_token"),
            createReq.grantTypes,
            "OIDC grant types"
        )
        assertEquals(listOf("openid", "profile"), createReq.scopes, "OIDC scopes")
        assertTrue(
            Regex("^[a-z0-9-]+$").matches(createReq.code),
            "派生 code 必须满足 ApplicationCreateReq 的编码规则; code=${createReq.code}"
        )

        val updated = capturedUpdatedApp()
        assertEquals("created-app-uuid", updated.uuid, "protocol 回写必须落在 createApplication 返回的应用上")
        assertEquals("OIDC", updated.protocol)
        assertEquals("oidc-generic", updated.templateCode)

        assertSame(resp, result, "返回值必须原样透传 ApplicationSecretResp")
    }

    @Test
    fun `instantiate uses req name and appType from config when provided`() {
        `when`(templateRepository.findByCode("oidc-generic")).thenReturn(template())
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        service.instantiate(
            tenantId = "10",
            code = "oidc-generic",
            req = TemplateInstantiateReq(
                name = "自定义巡检应用",
                config = mapOf("appType" to "SPA")
            )
        )

        val createReq = capturedCreateReq()
        assertEquals("自定义巡检应用", createReq.name, "显式 name 优先于模板名")
        assertEquals("SPA", createReq.appType, "config.appType 优先于默认 WEB")
    }

    @Test
    fun `instantiate HEADER protocol derives header grant and scopes`() {
        `when`(templateRepository.findByCode("header-gateway"))
            .thenReturn(template(code = "header-gateway", protocol = "HEADER"))
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        service.instantiate("10", "header-gateway", TemplateInstantiateReq(name = null))

        val createReq = capturedCreateReq()
        assertEquals(listOf("authorization_code"), createReq.grantTypes, "HEADER grant types")
        assertEquals(
            listOf("openid", "profile", "email"),
            createReq.scopes,
            "HEADER scopes（反代签名 userinfo 需要 email）"
        )

        val updated = capturedUpdatedApp()
        assertEquals("HEADER", updated.protocol)
        assertEquals("header-gateway", updated.templateCode)
    }

    @Test
    fun `instantiate LINK and SAML placeholder protocols fall back to default web set`() {
        val cases = listOf("LINK" to "tpl-link", "SAML" to "tpl-saml")
        cases.forEach { (protocol, code) ->
            `when`(templateRepository.findByCode(code)).thenReturn(template(code = code, protocol = protocol))
        }
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        cases.forEach { (_, code) ->
            service.instantiate("10", code, TemplateInstantiateReq(name = null))
        }

        val reqCaptor = ArgumentCaptor.forClass(net.uiam.authn.domain.req.ApplicationCreateReq::class.java)
        verify(applicationAdminService, times(2))
            .createApplication(eq("10") ?: "10", reqCaptor.capture() ?: dummyCreateReq())
        val reqs = reqCaptor.allValues
        assertEquals(listOf("authorization_code", "refresh_token"), reqs[0].grantTypes, "LINK 占位协议走默认 WEB grant 集")
        assertEquals(listOf("openid", "profile", "email"), reqs[0].scopes, "LINK 占位协议走默认 WEB scope 集")
        assertEquals(listOf("authorization_code", "refresh_token"), reqs[1].grantTypes, "SAML 占位协议走默认 WEB grant 集")
        assertEquals(listOf("openid", "profile", "email"), reqs[1].scopes, "SAML 占位协议走默认 WEB scope 集")

        val appCaptor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore, times(2)).updateApp(appCaptor.capture() ?: ApplicationEntity())
        assertEquals("LINK", appCaptor.allValues[0].protocol)
        assertEquals("tpl-link", appCaptor.allValues[0].templateCode)
        assertEquals("SAML", appCaptor.allValues[1].protocol)
        assertEquals("tpl-saml", appCaptor.allValues[1].templateCode)
    }

    @Test
    fun `instantiate skips protocol write-back when created app uuid is missing`() {
        `when`(templateRepository.findByCode("oidc-generic")).thenReturn(template())
        stubCreate(secretResp(uuid = "will-not-be-found"))
        // findAppByUuid 返回 null（应用尚未可查/uuid 缺失）——不应当抛错，透传继续
        `when`(applicationStore.findAppByUuid("will-not-be-found")).thenReturn(null)

        val result = service.instantiate("10", "oidc-generic", TemplateInstantiateReq(name = null))

        assertNotNull(result)
        verify(applicationStore, never()).updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())
    }

    // ----------------------------------------------------------------------
    // instantiate — default_paths 渲染（app-protocol-adapter Task 5 Addendum）
    // ----------------------------------------------------------------------

    @Test
    fun `instantiate renders default_paths placeholders with req config into customData and links homeUrl`() {
        // T4 种子 LINK 模板：default_paths={"launchUrl":"{workbenchUrl}"}，workbenchUrl 由租户填写
        `when`(templateRepository.findByCode("feishu")).thenReturn(
            template(code = "feishu", protocol = "LINK", defaultPaths = "{\"launchUrl\":\"{workbenchUrl}\"}")
        )
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        service.instantiate(
            "10",
            "feishu",
            TemplateInstantiateReq(
                name = null,
                config = mapOf("workbenchUrl" to "https://xxx.feishu.cn/app/1")
            )
        )

        val updated = capturedUpdatedApp()
        assertEquals(
            "{\"launchUrl\":\"https://xxx.feishu.cn/app/1\"}",
            updated.customData,
            "渲染后的 default_paths JSON 整体写入 customData"
        )
        assertEquals(
            "https://xxx.feishu.cn/app/1",
            updated.homeUrl,
            "渲染结果含 launchUrl 键时联动写入 homeUrl（LINK→REDIRECT homeUrl 的衔接）"
        )
    }

    @Test
    fun `instantiate keeps placeholder for missing config keys`() {
        `when`(templateRepository.findByCode("feishu")).thenReturn(
            template(
                code = "feishu",
                protocol = "LINK",
                defaultPaths = "{\"launchUrl\":\"{workbenchUrl}\",\"extra\":\"{missing}\"}"
            )
        )
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        service.instantiate(
            "10",
            "feishu",
            TemplateInstantiateReq(name = null, config = mapOf("workbenchUrl" to "https://w.example.com"))
        )

        val updated = capturedUpdatedApp()
        assertEquals(
            "{\"launchUrl\":\"https://w.example.com\",\"extra\":\"{missing}\"}",
            updated.customData,
            "已提供键渲染，缺失键保留 {placeholder} 原样"
        )
        assertEquals("https://w.example.com", updated.homeUrl)
    }

    @Test
    fun `instantiate does not set homeUrl when launchUrl still keeps placeholder`() {
        `when`(templateRepository.findByCode("feishu")).thenReturn(
            template(code = "feishu", protocol = "LINK", defaultPaths = "{\"launchUrl\":\"{workbenchUrl}\"}")
        )
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        service.instantiate("10", "feishu", TemplateInstantiateReq(name = null, config = emptyMap()))

        val updated = capturedUpdatedApp()
        assertEquals("{\"launchUrl\":\"{workbenchUrl}\"}", updated.customData, "缺键占位保留")
        assertNull(
            updated.homeUrl,
            "launchUrl 仍是占位符时不得写入 homeUrl，否则 LINK 应用会启动到字面 {workbenchUrl}"
        )
    }

    @Test
    fun `instantiate writes rendered paths without homeUrl linkage when launchUrl key absent`() {
        // OIDC 模板 default_paths 只有 redirectUri（无 launchUrl 键）：写 customData，不动 homeUrl
        `when`(templateRepository.findByCode("gitlab")).thenReturn(
            template(
                code = "gitlab",
                protocol = "OIDC",
                defaultPaths = "{\"redirectUri\":\"/users/auth/{appName}/callback\"}"
            )
        )
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        service.instantiate(
            "10",
            "gitlab",
            TemplateInstantiateReq(name = null, config = mapOf("appName" to "oidc"))
        )

        val updated = capturedUpdatedApp()
        assertEquals(
            "{\"redirectUri\":\"/users/auth/oidc/callback\"}",
            updated.customData
        )
        assertNull(updated.homeUrl, "无 launchUrl 键不得联动 homeUrl")
    }

    // ----------------------------------------------------------------------
    // instantiate — default_paths.redirectUri 注册（final review Fix A）
    // ----------------------------------------------------------------------

    @Test
    fun `instantiate registers template default redirectUri derived from domain config`() {
        // GitLab 形模板：default_paths.redirectUri 为相对路径，{appName} 由 config 渲染，
        // 拼接归一化 domain（trim 尾斜杠）成为绝对地址 —— 否则 launch 无 redirect_uri 可用
        `when`(templateRepository.findByCode("gitlab")).thenReturn(
            template(
                code = "gitlab",
                protocol = "OIDC",
                defaultPaths = "{\"redirectUri\":\"/users/auth/{appName}/callback\"}"
            )
        )
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        service.instantiate(
            "10",
            "gitlab",
            TemplateInstantiateReq(
                name = null,
                config = mapOf("domain" to "https://gitlab.example.com/", "appName" to "oidc")
            )
        )

        assertEquals(
            listOf("https://gitlab.example.com/users/auth/oidc/callback"),
            capturedCreateReq().redirectUris,
            "模板默认 redirectUri 必须按 domain+appName 派生为绝对地址并注册"
        )
    }

    @Test
    fun `instantiate leaves redirectUris empty and warns when default redirectUri placeholder unfilled`() {
        `when`(templateRepository.findByCode("gitlab")).thenReturn(
            template(
                code = "gitlab",
                protocol = "OIDC",
                defaultPaths = "{\"redirectUri\":\"/users/auth/{appName}/callback\"}"
            )
        )
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        val logs = captureServiceLogs {
            service.instantiate(
                "10",
                "gitlab",
                TemplateInstantiateReq(name = null, config = mapOf("domain" to "https://gitlab.example.com"))
            )
        }

        assertEquals(
            emptyList<String>(),
            capturedCreateReq().redirectUris,
            "占位符未渲染（缺 config 键）不得注册半成品 redirectUri"
        )
        assertTrue(
            logs.any { it.level == ch.qos.logback.classic.Level.WARN && it.formattedMessage.contains("gitlab") },
            "须输出 warn 并点名模板; logs=${logs.map { it.formattedMessage }}"
        )
    }

    @Test
    fun `instantiate leaves redirectUris empty when absolute default redirectUri keeps placeholder`() {
        // 绝对 URL 快路同样不得绕过占位符检查（final review Minor：https://{host}/cb 不得原样注册）
        `when`(templateRepository.findByCode("gitlab")).thenReturn(
            template(
                code = "gitlab",
                protocol = "OIDC",
                defaultPaths = "{\"redirectUri\":\"https://{host}.example.com/callback\"}"
            )
        )
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        val logs = captureServiceLogs {
            service.instantiate(
                "10",
                "gitlab",
                TemplateInstantiateReq(name = null, config = mapOf("domain" to "https://gitlab.example.com"))
            )
        }

        assertEquals(
            emptyList<String>(),
            capturedCreateReq().redirectUris,
            "绝对 URL 形态的占位未渲染同样不得注册"
        )
        assertTrue(
            logs.any { it.level == ch.qos.logback.classic.Level.WARN && it.formattedMessage.contains("gitlab") },
            "须输出 warn 并点名模板; logs=${logs.map { it.formattedMessage }}"
        )
    }

    @Test
    fun `instantiate leaves redirectUris empty when domain missing for relative default redirectUri`() {
        // 相对路径 redirectUri 无 domain 可拼 → 不注册（launch 走注册默认值的旧语义），不伪造参数
        `when`(templateRepository.findByCode("gitlab")).thenReturn(
            template(
                code = "gitlab",
                protocol = "OIDC",
                defaultPaths = "{\"redirectUri\":\"/users/auth/{appName}/callback\"}"
            )
        )
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        service.instantiate(
            "10",
            "gitlab",
            TemplateInstantiateReq(name = null, config = mapOf("appName" to "oidc"))
        )

        assertEquals(emptyList<String>(), capturedCreateReq().redirectUris, "缺 domain 不得派生非法 redirectUri")
    }

    @Test
    fun `instantiate uses absolute redirectUri from default_paths as is`() {
        `when`(templateRepository.findByCode("generic-sp")).thenReturn(
            template(
                code = "generic-sp",
                protocol = "OIDC",
                defaultPaths = "{\"redirectUri\":\"https://sp.example.com/signin-oidc\"}"
            )
        )
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        service.instantiate("10", "generic-sp", TemplateInstantiateReq(name = null, config = emptyMap()))

        assertEquals(
            listOf("https://sp.example.com/signin-oidc"),
            capturedCreateReq().redirectUris,
            "default_paths 已是绝对 URL 时原样注册，无需 domain"
        )
    }

    @Test
    fun `instantiate explicit config redirectUri overrides default_paths redirectUri`() {
        `when`(templateRepository.findByCode("gitlab")).thenReturn(
            template(
                code = "gitlab",
                protocol = "OIDC",
                defaultPaths = "{\"redirectUri\":\"/users/auth/{appName}/callback\"}"
            )
        )
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        service.instantiate(
            "10",
            "gitlab",
            TemplateInstantiateReq(
                name = null,
                config = mapOf(
                    "domain" to "https://gitlab.example.com",
                    "appName" to "oidc",
                    "redirectUri" to "https://custom.example.com/cb"
                )
            )
        )

        assertEquals(
            listOf("https://custom.example.com/cb"),
            capturedCreateReq().redirectUris,
            "config.redirectUri 显式提供时覆盖模板默认（config 优先）"
        )
    }

    /** 捕获 AppTemplateServiceImpl 的日志事件（logback ListAppender，用后即摘）。 */
    private fun captureServiceLogs(block: () -> Unit): List<ch.qos.logback.classic.spi.ILoggingEvent> {
        val logger = org.slf4j.LoggerFactory.getLogger(AppTemplateServiceImpl::class.java)
            as ch.qos.logback.classic.Logger
        val appender = ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent>()
        appender.start()
        logger.addAppender(appender)
        try {
            block()
        } finally {
            logger.detachAppender(appender)
        }
        return appender.list
    }

    @Test
    fun `instantiate leaves customData untouched when template has no default_paths`() {
        `when`(templateRepository.findByCode("oidc-generic")).thenReturn(template(defaultPaths = null))
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        service.instantiate("10", "oidc-generic", TemplateInstantiateReq(name = null))

        val updated = capturedUpdatedApp()
        assertNull(updated.customData)
        assertNull(updated.homeUrl)
    }

    @Test
    fun `instantiate degrades malformed default_paths instead of failing instantiation`() {
        `when`(templateRepository.findByCode("oidc-generic")).thenReturn(template(defaultPaths = "{not-json"))
        stubCreate(secretResp())
        stubAppForProtocolUpdate()

        val result = service.instantiate("10", "oidc-generic", TemplateInstantiateReq(name = null))

        assertNotNull(result, "坏 JSON 降级，不拖垮实例化")
        val updated = capturedUpdatedApp()
        assertNull(updated.customData)
        assertNull(updated.homeUrl)
    }

    @Test
    fun `derived client codes stay unique across consecutive instantiations of the same template`() {
        // 回归守卫：client code 后缀必须取随机熵。UUIDv7 的前 8 个 hex 是 unix 毫秒时间戳的高 32 位
        // （约 65.5s 才翻转一次），用它当后缀会让同一窗口内的连续实例化派生出相同 client_id，
        // 撞 authn_applications.client_id 全局唯一约束（跨租户）→ duplicate-key 500。
        `when`(templateRepository.findByCode("oidc-generic")).thenReturn(template())
        `when`(
            applicationAdminService.createApplication(
                eq("10") ?: "10",
                any(net.uiam.authn.domain.req.ApplicationCreateReq::class.java) ?: dummyCreateReq()
            )
        ).thenAnswer { secretResp() }
        stubAppForProtocolUpdate()

        repeat(25) { service.instantiate("10", "oidc-generic", TemplateInstantiateReq(name = null)) }

        val captor = ArgumentCaptor.forClass(net.uiam.authn.domain.req.ApplicationCreateReq::class.java)
        verify(applicationAdminService, times(25))
            .createApplication(eq("10") ?: "10", captor.capture() ?: dummyCreateReq())
        val codes = captor.allValues.map { it.code }
        assertEquals(
            25,
            codes.toSet().size,
            "连续实例化同一模板不得派生出重复 client code; codes=$codes"
        )
    }

    // ----------------------------------------------------------------------
    // verifyConfig — 模板守卫 + 委托 TemplateVerifyService（app-protocol-adapter Task 8）
    // ----------------------------------------------------------------------

    @Test
    fun `verifyConfig delegates to verify service and returns passing probe result`() {
        `when`(templateRepository.findByCode("oidc-generic")).thenReturn(template())

        val resp = service.verifyConfig(
            "oidc-generic",
            TemplateInstantiateReq(name = null, config = mapOf("domain" to "https://gitlab.example.com"))
        )

        assertTrue(resp.ok, "discovery 通过时 verifyConfig 整体 ok=true; checks=${resp.checks}")
        assertEquals(1, resp.checks.size)
        assertTrue(resp.checks[0].ok)
        assertEquals(
            "https://gitlab.example.com/.well-known/openid-configuration",
            probedUrls.single(),
            "verifyConfig 必须委托 TemplateVerifyService 按协议发起探测"
        )
    }

    @Test
    fun `verifyConfig surfaces failed probe as ok false without throwing`() {
        `when`(templateRepository.findByCode("oidc-generic")).thenReturn(template())
        nextProbeResponse = { httpResponse(500) }

        val resp = service.verifyConfig(
            "oidc-generic",
            TemplateInstantiateReq(name = null, config = mapOf("domain" to "https://gitlab.example.com"))
        )

        assertEquals(false, resp.ok, "探测失败时整体 ok=false，不抛异常")
        assertEquals(false, resp.checks[0].ok)
        assertTrue(!resp.checks[0].message.isNullOrBlank(), "失败 check 必须携带原因")
    }

    @Test
    fun `verifyConfig throws business exception when template does not exist`() {
        `when`(templateRepository.findByCode("nope")).thenReturn(null)

        val ex = assertThrows<ProblemException> {
            service.verifyConfig("nope", TemplateInstantiateReq(name = null))
        }

        assertTrue(ex.message!!.contains("模板不存在"), "message=${ex.message}")
    }

    // ----------------------------------------------------------------------
    // listTemplates — 目录映射
    // ----------------------------------------------------------------------

    @Test
    fun `listTemplates maps entities and parses JSON columns to JsonNode`() {
        `when`(templateRepository.findAll()).thenReturn(
            listOf(
                template(
                    configSchema = "{\"fields\":[{\"key\":\"redirectUri\"}]}",
                    defaultPaths = "[\"/callback\"]"
                )
            )
        )

        val resps = service.listTemplates()

        assertEquals(1, resps.size)
        val resp = resps[0]
        assertEquals("oidc-generic", resp.code)
        assertEquals("Generic OIDC App", resp.name)
        assertEquals("standard", resp.category)
        assertEquals("OIDC", resp.protocol)
        assertNull(resp.iconUrl)
        assertNull(resp.docsUrl)
        assertNotNull(resp.configSchema, "configSchema 必须解析为 JsonNode")
        assertTrue(resp.configSchema!!.isObject)
        assertTrue(resp.configSchema!!.has("fields"))
        assertNotNull(resp.defaultPaths)
        assertTrue(resp.defaultPaths!!.isArray)
        assertEquals(3, resp.sortOrder)
        assertEquals(true, resp.enabled)
    }

    @Test
    fun `listTemplates degrades malformed JSON columns to null instead of failing the listing`() {
        `when`(templateRepository.findAll()).thenReturn(
            listOf(template(configSchema = "{not-json", defaultPaths = null))
        )

        val resps = service.listTemplates()

        assertEquals(1, resps.size)
        assertNull(resps[0].configSchema, "坏 JSON 必须降级为 null")
        assertNull(resps[0].defaultPaths)
    }
}
