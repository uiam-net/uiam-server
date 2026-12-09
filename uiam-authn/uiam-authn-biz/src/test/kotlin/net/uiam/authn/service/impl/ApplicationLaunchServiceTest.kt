package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import net.uiam.core.domain.enums.ErrorCodeEnum
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.UserLaunchContext
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.resp.ApplicationLaunchResp
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.protocol.storage.DefaultProtocolStorageFactory
import net.uiam.protocol.storage.IProtocolStorage
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.util.UUID

/**
 * [ApplicationLaunchService] 单元测试（app-protocol-adapter Task 5/6）。
 *
 * 协议分发矩阵（表驱动）：
 * - OIDC → REDIRECT `/oauth2/authorize?client_id=..&response_type=code&redirect_uri=..&scope=..&state=..`，
 *   state（uuid v4）以 key=`launch:{state}`、value=appId、TTL 5min 存入 DefaultProtocolStorage；
 *   Task 6：scope=`openid` + allowedScopes 前 5（去重保序）、customData.loginInitiateUrl 优先直跳；
 * - LINK → REDIRECT homeUrl（空 → APPLICATION_NOT_LAUNCHABLE）；
 * - HEADER → REDIRECT homeUrl（空 → APPLICATION_NOT_LAUNCHABLE）；
 * - SAML / LDAP_SERVER → APPLICATION_NOT_LAUNCHABLE("该协议启动将在后续版本提供")；
 * - 未知协议 → fail-closed APPLICATION_NOT_LAUNCHABLE。
 *
 * 使用原生 Mockito（无 mockito-kotlin，见 Task 1 结论）；Mockito 匹配器对 Kotlin 非空参数
 * 返回 null 时须用 `?:` 兜底（同 AppTemplateServiceTest 惯例）。
 */
class ApplicationLaunchServiceTest {

    private val applicationRepository: ApplicationRepository = mock(ApplicationRepository::class.java)
    private val storageFactory: DefaultProtocolStorageFactory = mock(DefaultProtocolStorageFactory::class.java)
    private val storage: IProtocolStorage = mock(IProtocolStorage::class.java)

    private val service = ApplicationLaunchService(
        applicationRepository = applicationRepository,
        protocolStorageFactory = storageFactory,
    )

    private val user = UserLaunchContext(userId = "100", username = "alice", email = "alice@example.com")

    private fun app(
        protocol: String,
        clientId: String? = "spa-client",
        homeUrl: String? = null,
        redirectUris: String? = null,
        id: Long? = 42L,
        uuid: String? = "app-uuid",
        allowedScopes: String? = null,
        customData: String? = null,
    ): ApplicationEntity = ApplicationEntity(
        id = id,
        uuid = uuid,
        tenantId = 10L,
        clientId = clientId,
        name = "App",
        protocol = protocol,
        homeUrl = homeUrl,
        redirectUris = redirectUris,
        allowedScopes = allowedScopes,
        customData = customData,
    )

    private fun stubStorage() {
        `when`(storageFactory.getDefaultStorage()).thenReturn(storage)
    }

    /** 无参匹配器兜底（Kotlin 非空参数 + Mockito 匹配器惯例） */
    private fun dummyApp(): ApplicationEntity = app("OIDC")

    // ----------------------------------------------------------------------
    // 协议分发矩阵（表驱动）
    // ----------------------------------------------------------------------

    @Test
    fun `protocol dispatch matrix`() {
        val cases = listOf(
            // (protocol, homeUrl, redirectUris, 期望 binding, 期望 launchUrl 包含片段, 期望异常消息片段)
            MatrixCase("OIDC", null, "[\"https://cb.example.com/cb\"]", "REDIRECT", "/oauth2/authorize?", null),
            MatrixCase("LINK", "https://xxx.feishu.cn/app/1", null, "REDIRECT", "https://xxx.feishu.cn/app/1", null),
            MatrixCase("HEADER", "https://gw.example.com/portal", null, "REDIRECT", "https://gw.example.com/portal", null),
            MatrixCase("SAML", "https://saml.example.com", null, null, null, "该协议启动将在后续版本提供"),
            MatrixCase("LDAP_SERVER", null, null, null, null, "该协议启动将在后续版本提供"),
            MatrixCase("WEIRD_UNKNOWN", "https://x.example.com", null, null, null, null),
        )

        cases.forEach { case ->
            // 各行共用 storage mock，先清掉上一行的交互记录，保证 verifyNoInteractions 只看本行
            Mockito.clearInvocations(storage)
            stubStorage()
            val entity = app(case.protocol, homeUrl = case.homeUrl, redirectUris = case.redirectUris)

            if (case.expectedMessage != null || case.expectedBinding == null) {
                // 不可启动行：业务异常，不产出 binding
                val ex = assertThrows<ProblemException> { service.launch("10", entity, user) }
                assertEquals(ErrorCodeEnum.APPLICATION_NOT_LAUNCHABLE.problemCode, ex.code, "protocol=${case.protocol} 应为 APPLICATION_NOT_LAUNCHABLE")
                case.expectedMessage?.let { assertTrue(ex.message!!.contains(it), "message=${ex.message}") }
                verifyNoInteractions(storage)
            } else {
                val result = service.launch("10", entity, user)
                assertEquals(case.expectedBinding, result.binding, "protocol=${case.protocol}")
                assertTrue(
                    result.launchUrl!!.contains(case.expectedLaunchUrlFragment!!),
                    "protocol=${case.protocol} launchUrl=${result.launchUrl}",
                )
            }
        }
    }

    private data class MatrixCase(
        val protocol: String,
        val homeUrl: String?,
        val redirectUris: String?,
        val expectedBinding: String?,
        val expectedLaunchUrlFragment: String?,
        val expectedMessage: String?,
    )

    // ----------------------------------------------------------------------
    // OIDC — 授权端点 + state 留痕
    // ----------------------------------------------------------------------

    @Test
    fun `launch OIDC app returns redirect to authorize endpoint with registered redirect_uri`() {
        stubStorage()

        val result = service.launch(
            "10",
            app("OIDC", clientId = "spa-client", redirectUris = "[\"https://app.example.com/cb\"]"),
            user,
        )

        assertEquals(ApplicationLaunchResp.BINDING_REDIRECT, result.binding)
        assertNull(result.post)
        val url = result.launchUrl
        assertTrue(url!!.startsWith("/oauth2/authorize?"), "url=$url")
        assertTrue(url.contains("client_id=spa-client"), "url=$url")
        assertTrue(url.contains("response_type=code"), "url=$url")
        assertTrue(url.contains("redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb"), "redirect_uri 须 URL 编码: url=$url")
    }

    @Test
    fun `launch OIDC app stores fresh state in protocol storage keyed by appId with 5 minute ttl`() {
        stubStorage()

        val result = service.launch("10", app("OIDC", id = 42L, redirectUris = null), user)

        val state = result.launchUrl!!.substringAfter("state=")
        assertDoesNotThrow { UUID.fromString(state) }

        val keyCaptor = ArgumentCaptor.forClass(String::class.java)
        val valueCaptor = ArgumentCaptor.forClass(String::class.java)
        val ttlCaptor = ArgumentCaptor.forClass(Long::class.javaObjectType)
        verify(storage).storeKeyValue(keyCaptor.capture() ?: "", valueCaptor.capture() ?: "", ttlCaptor.capture() ?: 0L)
        assertEquals("launch:$state", keyCaptor.value)
        assertEquals("42", valueCaptor.value, "state 的 value 必须是 appId（雪花内部 id，服务端留痕）")
        assertEquals(300L, ttlCaptor.value, "TTL 5min = 300s")
    }

    @Test
    fun `launch OIDC falls back to repository redirect uris when entity value is blank`() {
        stubStorage()
        `when`(applicationRepository.findAppByUuid("app-uuid")).thenReturn(
            app("OIDC", redirectUris = "[\"https://fresh.example.com/cb\"]")
        )

        val result = service.launch("10", app("OIDC", redirectUris = null), user)

        assertTrue(
            result.launchUrl!!.contains("redirect_uri=https%3A%2F%2Ffresh.example.com%2Fcb"),
            "url=${result.launchUrl}",
        )
    }

    @Test
    fun `launch OIDC without registered redirect uri omits redirect_uri param`() {
        stubStorage()

        val result = service.launch("10", app("OIDC", redirectUris = null, uuid = null), user)

        val url = result.launchUrl!!
        assertTrue(!url.contains("redirect_uri="), "未注册 redirect_uri 时不得伪造参数: url=$url")
        assertTrue(url.contains("state="), "url=$url")
    }

    // ----------------------------------------------------------------------
    // OIDC — scope 组装（Task 6）：openid + allowedScopes 前 5（去重保序）
    // ----------------------------------------------------------------------

    @Test
    fun `launch OIDC app requests openid plus first five allowed scopes deduped in order`() {
        stubStorage()

        val result = service.launch(
            "10",
            app(
                "OIDC",
                redirectUris = "[\"https://app.example.com/cb\"]",
                allowedScopes = "[\"profile\", \"openid\", \"email\", \"read\", \"write\", \"admin\"]",
            ),
            user,
        )

        val url = result.launchUrl!!
        assertTrue(url.contains("redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb"), "url=$url")
        // 空格是 scope 的合法分隔符，编码在整体 query 拼接时做（URLEncoder 空格 → +，同 T5 惯例）
        assertTrue(
            url.contains("scope=openid+profile+email+read+write"),
            "scope 须为 openid + allowedScopes 前 5（去重保序）: url=$url",
        )
        assertTrue(!url.contains("admin"), "第 6 个及以后的 allowedScope 不参与: url=$url")
        // 参数顺序遵循契约：client_id → response_type → redirect_uri → scope → state
        val clientIdx = url.indexOf("client_id=")
        val responseTypeIdx = url.indexOf("response_type=")
        val redirectIdx = url.indexOf("redirect_uri=")
        val scopeIdx = url.indexOf("scope=")
        val stateIdx = url.indexOf("state=")
        assertTrue(
            clientIdx < responseTypeIdx && responseTypeIdx < redirectIdx &&
                redirectIdx < scopeIdx && scopeIdx < stateIdx,
            "参数顺序应为 client_id/response_type/redirect_uri/scope/state: url=$url",
        )
    }

    @Test
    fun `launch OIDC app without allowed scopes still requests openid scope`() {
        stubStorage()

        val result = service.launch("10", app("OIDC", redirectUris = null, allowedScopes = null), user)

        assertTrue(result.launchUrl!!.contains("scope=openid"), "url=${result.launchUrl}")
    }

    // ----------------------------------------------------------------------
    // OIDC — loginInitiateUrl 优先（Task 6）：IdP-initiated 直跳 SP 入口
    // ----------------------------------------------------------------------

    @Test
    fun `launch OIDC app with customData loginInitiateUrl returns SP entry url directly`() {
        stubStorage()

        val result = service.launch(
            "10",
            app(
                "OIDC",
                redirectUris = "[\"https://app.example.com/cb\"]",
                customData = "{\"loginInitiateUrl\": \"https://sp.example.com/sso/init\"}",
            ),
            user,
        )

        assertEquals(ApplicationLaunchResp.BINDING_REDIRECT, result.binding)
        assertEquals("https://sp.example.com/sso/init", result.launchUrl, "loginInitiateUrl 存在时直接返回 SP 入口 URL")
        assertNull(result.post)
        // IdP-initiated 直跳不经过授权端点，无需 state 留痕
        verifyNoInteractions(storage)
    }

    @Test
    fun `launch OIDC app ignores blank or malformed customData loginInitiateUrl`() {
        stubStorage()

        val blank = service.launch(
            "10",
            app("OIDC", customData = "{\"loginInitiateUrl\": \"   \"}"),
            user,
        )
        val malformed = service.launch(
            "10",
            app("OIDC", customData = "not-json"),
            user,
        )

        assertTrue(blank.launchUrl!!.startsWith("/oauth2/authorize?"), "url=${blank.launchUrl}")
        assertTrue(malformed.launchUrl!!.startsWith("/oauth2/authorize?"), "url=${malformed.launchUrl}")
    }

    // ----------------------------------------------------------------------
    // LINK / HEADER — homeUrl 分支
    // ----------------------------------------------------------------------

    @Test
    fun `launch LINK app without homeUrl is not launchable`() {
        val ex = assertThrows<ProblemException> {
            service.launch("10", app("LINK", homeUrl = "  "), user)
        }

        assertEquals(ErrorCodeEnum.APPLICATION_NOT_LAUNCHABLE.problemCode, ex.code)
        verifyNoInteractions(storage)
    }

    @Test
    fun `launch HEADER app without homeUrl is not launchable`() {
        val ex = assertThrows<ProblemException> {
            service.launch("10", app("HEADER", homeUrl = null), user)
        }

        assertEquals(ErrorCodeEnum.APPLICATION_NOT_LAUNCHABLE.problemCode, ex.code)
    }
}
