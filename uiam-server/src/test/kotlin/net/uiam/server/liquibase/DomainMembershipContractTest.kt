package net.uiam.server.liquibase

import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * 域归属契约：核心表必须在正确的业务域文件中创建（16 域核心->边缘编排的骨架断言）。
 * 历史上 application/security 表散落在 06-authn、agent 表散落在 05-application，
 * 本测试防止归属再次漂移。
 */
class DomainMembershipContractTest {

    private val root: Path = javaClass.classLoader
        .getResource("db/changelog/db.changelog-master.yaml")
        ?.let { Path.of(it.toURI()).parent }
        ?: error("changelog not on classpath")

    private val tableLocations: Map<String, String> by lazy {
        val acc = mutableMapOf<String, String>()
        java.nio.file.Files.walk(root.resolve("migrations")).use { s ->
            s.filter { it.fileName.toString().endsWith(".yaml") }.forEach { file ->
                val domain = file.parent.fileName.toString()
                val content = file.toFile().readText()
                Regex("(?m)^\\s*- createTable:\\s*\\n\\s*tableName: ([a-z0-9_]+)")
                    .findAll(content)
                    .forEach { acc[it.groupValues[1]] = domain }
            }
        }
        acc
    }

    @Test
    fun `核心底座域`() {
        assertEquals("01-tenant", tableLocations["tenant_tenants"])
        assertEquals("01-tenant", tableLocations["tenant_settings"])
        assertEquals("02-space", tableLocations["tenant_spaces"])
        assertEquals("03-identity", tableLocations["identity_identities"])
        assertEquals("03-identity", tableLocations["identity_memberships"])
        assertEquals("03-identity", tableLocations["identity_credentials"])
        assertEquals("04-organization", tableLocations["org_organizations"])
    }

    @Test
    fun `应用域应包含密钥与 scope 表（自 06-authn 迁回）`() {
        assertEquals("05-application", tableLocations["authn_applications"])
        assertEquals("05-application", tableLocations["authn_application_secrets"])
        assertEquals("05-application", tableLocations["authn_app_keys"])
        assertEquals("05-application", tableLocations["authn_app_key_configs"])
        assertEquals("05-application", tableLocations["uiam_scopes"])
        assertEquals("05-application", tableLocations["uiam_app_templates"])
    }

    @Test
    fun `authn 域只保留 OAuth2 运行时表`() {
        assertEquals("06-authn", tableLocations["authn_oauth2_authorizations"])
        assertEquals("06-authn", tableLocations["authn_oauth2_authorization_consents"])
        assertEquals("06-authn", tableLocations["authn_token_exchange_logs"])
    }

    @Test
    fun `security 域应包含账号安全全家桶（合并自 06-authn 与 13-security-ext）`() {
        listOf(
            "security_login_attempts", "security_mfa_credentials", "authn_device_policies",
            "security_user_devices", "security_webauthn_credentials", "security_webauthn_challenges",
            "authn_one_time_tokens", "security_password_histories", "security_alerts"
        ).forEach { table ->
            assertEquals("08-security", tableLocations[table], "$table 应归属 08-security")
        }
    }

    @Test
    fun `agent 与 metadata 域`() {
        assertEquals("13-agent", tableLocations["agent_tools"])
        assertEquals("13-agent", tableLocations["identity_agent_identities"])
        assertEquals("14-metadata", tableLocations["metadata_attributes"])
        assertEquals("14-metadata", tableLocations["metadata_attribute_options"])
        assertEquals("14-metadata", tableLocations["metadata_attribute_role_permissions"])
        assertEquals("14-metadata", tableLocations["metadata_taxonomy_terms"])
        // 刻意保留一版供回滚核对的退役标签表仍在 identity 域
        assertEquals("03-identity", tableLocations["identity_tags"])
    }

    @Test
    fun `审计表保留 tenant_code 自然键设计（跨租户审计，GLOBAL_UNSCOPED）`() {
        assertEquals("09-audit", tableLocations["sys_logs"])
        val sysLogs = root.resolve("migrations/09-audit/001-sys-logs-create.yaml").toFile().readText()
        assertTrue(sysLogs.contains("name: tenant_code"), "sys_logs 的 tenant_code 是刻意设计，不应被改动")
    }
}
