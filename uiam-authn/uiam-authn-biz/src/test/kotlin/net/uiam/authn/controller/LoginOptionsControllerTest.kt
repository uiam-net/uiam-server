package net.uiam.authn.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.anyBoolean
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.resp.LoginOptionsResp
import net.uiam.connector.core.api.ConnectorProvider
import net.uiam.connector.core.api.LoginMode
import net.uiam.connector.core.domain.entity.ConnectorConfigEntity
import net.uiam.connector.core.registry.ConnectorRegistry
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.ISystemConfigService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.authn.service.OidcClientApplicationRow
import net.uiam.authn.service.OidcClientDirectory

/**
 * [LoginOptionsController] 单元测试（U1 user-app completion Task 3，branch (b)）。
 *
 * 重点钉住与托管页 `/login/options` 的行为差异：
 * - client_id 缺失 / 未知：不报错，连接器与 passkey 按关渲染，但 `self_signup_enabled` /
 *   `qr_enabled` 仍返回真实开关值（托管页降级形状无注册开关，也不读空间配置）；
 * - 有 client_id：OidcClientDirectory / ConnectorConfigService /
 *   SpaceRepository / ConnectorRegistry 解析。
 */
class LoginOptionsControllerTest {

    private val clientDirectory = mock(OidcClientDirectory::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)
    private val spaceRepository = mock(SpaceRepository::class.java)
    private val connectorConfigService = mock(ConnectorConfigService::class.java)
    private val connectorRegistry = mock(ConnectorRegistry::class.java)
    private val systemConfigService = mock(ISystemConfigService::class.java)

    private val controller = LoginOptionsController(
        clientDirectory = clientDirectory,
        tenantService = tenantService,
        spaceRepository = spaceRepository,
        connectorConfigService = connectorConfigService,
        connectorRegistry = connectorRegistry,
        systemConfigService = systemConfigService,
    )

    private fun stubSelfSignup(enabled: Boolean) {
        // Mockito 匹配器对 Kotlin 非空参数返回 null，须用 `?:` 兜底（UserApplicationControllerTest 同款惯例）
        `when`(
            systemConfigService.getBoolean(
                eq("login.allow_self_signup") ?: "login.allow_self_signup",
                anyBoolean()
            )
        ).thenReturn(enabled)
    }

    private fun stubAppName(value: String = "uiam") {
        `when`(
            systemConfigService.getValue(
                eq("branding.app_name") ?: "branding.app_name",
                eq("uiam") ?: "uiam"
            )
        ).thenReturn(value)
    }

    @Test
    fun `client-less call degrades to first-party defaults with real signup flag`() {
        stubSelfSignup(enabled = true)
        stubAppName()

        val resp = controller.loginOptions(null)

        assertEquals("uiam", resp.appName)
        assertEquals(null, resp.spaceId, "client 未解析时不下发空间 uuid（社交入口降级）")
        assertTrue(resp.connectors.isEmpty())
        assertFalse(resp.passkeyEnabled, "未解析空间时 passkey 按关渲染（fail-closed）")
        assertTrue(resp.qrEnabled)
        assertTrue(resp.selfSignupEnabled, "注册开关读系统级 sys_config，client 缺失也不丢")
    }

    @Test
    fun `unknown client_id degrades identically to missing one`() {
        stubSelfSignup(enabled = false)
        `when`(clientDirectory.findByClientId("nope")).thenReturn(null)
        stubAppName()

        val resp = controller.loginOptions("nope")

        assertEquals("uiam", resp.appName)
        assertTrue(resp.connectors.isEmpty())
        assertFalse(resp.passkeyEnabled)
        assertTrue(resp.qrEnabled)
        assertFalse(resp.selfSignupEnabled)
    }

    @Test
    fun `client_id resolves space connectors passkey and app name`() {
        stubSelfSignup(enabled = true)
        `when`(clientDirectory.findByClientId("portal"))
            .thenReturn(
                OidcClientApplicationRow(
                    name = "User Portal",
                    clientId = "portal",
                    tenantId = 10L,
                    defaultSpaceCode = "workspace-main",
                )
            )
        `when`(spaceRepository.findSpaceByCode(10L, "workspace-main")).thenReturn(
            SpaceEntity(id = 30L, uuid = "space-uuid-30", passkeyEnabled = true)
        )
        val connector = ConnectorConfigEntity().apply { connectorType = "feishu" }
        `when`(connectorConfigService.listEnabled(30L, null)).thenReturn(listOf(connector))
        val provider = mock(ConnectorProvider::class.java)
        `when`(provider.getLoginMode()).thenReturn(LoginMode.EMBEDDED)
        `when`(connectorRegistry.getProvider("feishu")).thenReturn(provider)

        val resp = controller.loginOptions("portal")

        assertEquals("User Portal", resp.appName)
        assertEquals("space-uuid-30", resp.spaceId, "下发解析出的默认空间 uuid（社交登录 space_id 参数源）")
        assertEquals(listOf(LoginOptionsResp.ConnectorOption(type = "feishu", mode = "embedded")), resp.connectors)
        assertTrue(resp.passkeyEnabled, "passkey_enabled 取空间列（与托管页同源）")
        assertTrue(resp.qrEnabled)
        assertTrue(resp.selfSignupEnabled)
    }

    @Test
    fun `client without default space code renders no connectors but keeps flags`() {
        stubSelfSignup(enabled = false)
        `when`(clientDirectory.findByClientId("bare"))
            .thenReturn(
                OidcClientApplicationRow(
                    name = null,
                    clientId = "bare",
                    tenantId = 10L,
                    defaultSpaceCode = null,
                )
                )
        stubAppName()

        val resp = controller.loginOptions("bare")

        // 应用名回退链 name → clientId → "uiam"（与托管页同口径，兜底值用第一方小写）
        assertEquals("bare", resp.appName)
        assertTrue(resp.connectors.isEmpty())
        assertFalse(resp.passkeyEnabled)
        assertTrue(resp.qrEnabled)
        assertFalse(resp.selfSignupEnabled)
    }

    @Test
    fun `unknown connector type falls back to redirect mode`() {
        stubSelfSignup(enabled = false)
        `when`(clientDirectory.findByClientId("portal"))
            .thenReturn(
                OidcClientApplicationRow(
                    name = "User Portal",
                    clientId = "portal",
                    tenantId = 10L,
                    defaultSpaceCode = "workspace-main",
                )
            )
        `when`(spaceRepository.findSpaceByCode(10L, "workspace-main")).thenReturn(
            SpaceEntity(id = 30L, uuid = "space-uuid-30", passkeyEnabled = false)
        )
        val connector = ConnectorConfigEntity().apply { connectorType = "mystery" }
        `when`(connectorConfigService.listEnabled(30L, null)).thenReturn(listOf(connector))
        `when`(connectorRegistry.getProvider("mystery")).thenReturn(null)

        val resp = controller.loginOptions("portal")

        assertEquals(listOf(LoginOptionsResp.ConnectorOption(type = "mystery", mode = "redirect")), resp.connectors)
    }
}
