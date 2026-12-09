package net.uiam.server.liquibase

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * 种子终态契约：全新安装的种子直接写入终态（无插入后改名/修正/删除的历史绕路），
 * DDL 文件不携带种子数据，全部种子收敛在 data/。
 */
class SeedContentContractTest {

    private val root: Path = javaClass.classLoader
        .getResource("db/changelog/db.changelog-master.yaml")
        ?.let { Path.of(it.toURI()).parent }
        ?: error("changelog not on classpath")

    @Test
    fun `migrations 目录不得携带任何种子 insert`() {
        Files.walk(root.resolve("migrations")).use { s ->
            s.filter { it.fileName.toString().endsWith(".yaml") }.forEach { file ->
                val content = file.toFile().readText()
                assertFalse(
                    content.contains("- insert:"),
                    "${file.fileName} 不应包含 insert（种子数据统一放 data/）"
                )
            }
        }
    }

    @Test
    fun `data 目录不得包含 UPDATE 或 DELETE（全新安装只插入终态）`() {
        dataYamls().forEach { file ->
            val content = file.toFile().readText()
            assertFalse(content.contains("UPDATE "), "${file.fileName} 不应包含 UPDATE（终态直接写入）")
            assertFalse(content.contains("DELETE "), "${file.fileName} 不应包含 DELETE（终态直接写入）")
        }
    }

    @Test
    fun `attribute 与 taxonomy 权限应为终名终码`() {
        val content = root.resolve("data/05-init-attribute-permissions.yaml").toFile().readText()
        listOf(
            "tenant:attribute:list", "tenant:attribute:view", "tenant:attribute:create",
            "tenant:attribute:update", "tenant:attribute:delete", "tenant:attribute:sort",
            "tenant:taxonomy_term:list", "tenant:taxonomy_term:delete"
        ).forEach { code ->
            assertTrue(content.contains(code), "data/05 应含终态权限码 $code")
        }
        dataYamls().forEach { file ->
            // 只校验有效内容；文件头的历史说明注释允许提及旧名
            val effective = file.toFile().readText().lines()
                .filterNot { it.trimStart().startsWith("#") }
                .joinToString("\n")
            assertFalse(
                effective.contains("custom_field"),
                "${file.fileName} 不应残留 custom_field 历史命名"
            )
        }
    }

    @Test
    fun `attribute 菜单应为终态且系统菜单无字典管理`() {
        val menus = root.resolve("data/14-init-attribute-menus.yaml").toFile().readText()
        assertTrue(menus.contains("扩展属性"), "应有 扩展属性 菜单")
        assertTrue(menus.contains("字典词条"), "应有 字典词条 菜单")
        assertTrue(menus.contains("tenant:attribute:list") && menus.contains("tenant:taxonomy_term:list"))
        val systemMenus = root.resolve("data/12-init-system-menus.yaml").toFile().readText()
        assertFalse(systemMenus.contains("字典管理"), "系统菜单不应再包含已退役的 字典管理")
        // 三处失效 rule 应在源头写对
        assertTrue(systemMenus.contains("tenant:sessions:view"))
        assertTrue(systemMenus.contains("tenant:online_users:view"))
        assertTrue(systemMenus.contains("tenant:logs:view"))
        assertFalse(systemMenus.contains("tenant:session:view'"))
        assertFalse(systemMenus.contains("tenant:online:user:view"))
        assertFalse(systemMenus.contains("tenant:system:logs:view"))
    }

    @Test
    fun `租户菜单空间管理 rule 应为单数 space`() {
        val tenantMenus = root.resolve("data/11-init-tenant-menus.yaml").toFile().readText()
        assertTrue(tenantMenus.contains("tenant:space:view"))
        assertFalse(tenantMenus.contains("tenant:spaces:view"), "不应再依赖事后修正的复数 rule")
    }

    @Test
    fun `scope 与系统默认配置种子应各自独立成文件`() {
        val scopes = root.resolve("data/06-init-scopes.yaml").toFile().readText()
        listOf("openid", "profile", "email", "offline_access", "crm.read", "crm.write").forEach {
            assertTrue(scopes.contains(it), "data/06 应预置 scope $it")
        }
        val configs = root.resolve("data/07-init-system-configs.yaml").toFile().readText()
        listOf("login.allow_self_signup", "login.allow_magic_link", "security.password_history_count")
            .forEach { key ->
                assertTrue(configs.contains(key), "data/07 应预置配置 $key")
            }
    }

    @Test
    fun `内置角色模板三件套`() {
        assertEquals(
            true,
            root.resolve("data/20-init-system-roles.yaml").toFile().readText().contains("system_admin") &&
                root.resolve("data/21-init-space-roles.yaml").toFile().readText().contains("space_admin") &&
                root.resolve("data/22-init-tenant-roles.yaml").toFile().readText().contains("tenant_admin")
        )
    }

    @Test
    fun `space 权限不得再与 tenant 权限复用 uuid`() {
        val space = root.resolve("data/02-init-space-permissions.yaml").toFile().readText()
        val tenant = root.resolve("data/03-init-tenant-permissions.yaml").toFile().readText()
        val tenantUuids = Regex("'([0-9a-f-]{36})'").findAll(tenant).map { it.groupValues[1] }.toSet()
        val dup = Regex("'([0-9a-f-]{36})'").findAll(space)
            .map { it.groupValues[1] }
            .filter { it in tenantUuids }
            .toList()
        assertTrue(dup.isEmpty(), "data/02 与 data/03 不应复用 uuid: $dup")
    }

    private fun dataYamls(): List<Path> = Files.list(root.resolve("data")).use { s ->
        s.filter { it.fileName.toString().endsWith(".yaml") }.toList().sorted()
    }
}
