package net.uiam.server.liquibase

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * changelog 三层布线契约：master -> indexes/NN-域.yaml -> migrations/NN-域 下的 migration 文件，
 * 以及 indexes/99-data-init.yaml -> data/ 下的种子文件。
 *
 * 目录遍历驱动（不硬编码文件清单）：新增域/文件只要符合布线与命名规则即通过，
 * 漏 include、孤儿文件、编号跳号、命名违规都会红。
 */
class ChangelogStructureContractTest {

    private val changelogRoot: Path = changelogRoot()

    @Test
    fun `master 应按核心到边缘顺序 include 18 个域索引加 data-init`() {
        val includes = includeFiles(text("db.changelog-master.yaml"))
        val expected = EXPECTED_DOMAIN_INDEXES.map { "db/changelog/indexes/$it.yaml" }
        assertEquals(expected, includes, "master include 顺序应与域核心->边缘编排一致")
    }

    @Test
    fun `每个域索引应恰好 include 其 migrations 目录下的全部文件`() {
        domainDirs().forEach { dir ->
            val domain = dir.fileName.toString()
            val includes = includeFiles(text("indexes/$domain.yaml"))
                .filter { it.startsWith("db/changelog/migrations/$domain/") }
            val onDisk = Files.list(dir).use { s ->
                s.filter { it.fileName.toString().endsWith(".yaml") }
                    .map { "db/changelog/migrations/$domain/" + it.fileName }
                    .toList().sorted()
            }
            assertEquals(onDisk, includes, "indexes/$domain.yaml 的 include 应与目录内容一一对应且有序")
        }
    }

    @Test
    fun `99-data-init 应恰好 include data 目录下全部种子文件`() {
        val includes = includeFiles(text("indexes/99-data-init.yaml"))
            .filter { it.startsWith("db/changelog/data/") }
        val onDisk = Files.list(dataDir()).use { s ->
            s.filter { it.fileName.toString().endsWith(".yaml") }
                .map { "db/changelog/data/" + it.fileName }
                .toList().sorted()
        }
        assertEquals(onDisk, includes, "99-data-init 的 include 应覆盖 data/ 全部文件")
    }

    @Test
    fun `migration 文件命名应符合 NNN 实体-操作 约定且域内编号密集`() {
        domainDirs().forEach { dir ->
            val names = Files.list(dir).use { s ->
                s.filter { it.fileName.toString().endsWith(".yaml") }
                    .map { it.fileName.toString() }
                    .toList().sorted()
            }
            names.forEach { name ->
                assertTrue(
                    Regex("""^\d{3}-[a-z][a-z0-9-]*\.yaml$""").matches(name),
                    "$dir 中文件名不符合 NNN-{entity}-{operation}.yaml 约定: $name"
                )
            }
            val numbers = names.map { it.substring(0, 3).toInt() }
            assertEquals((1..numbers.size).toList(), numbers, "$dir 域内编号应从 001 起密集无跳号")
        }
    }

    @Test
    fun `data 文件应落在权限 scope-config 菜单 角色 编号段`() {
        val names = Files.list(dataDir()).use { s ->
            s.filter { it.fileName.toString().endsWith(".yaml") }
                .map { it.fileName.toString() }
                .toList()
        }
        // 17 = authn-flow 内置流程/策略种子（17-init-authn-flows）
        // 29 = authn-flow 管理面权限码（29-init-authn-flow-permissions）
        // 26 = 批次权限码增量（26-init-p12-permissions：新权限码 + 内置角色矩阵重绑）
        // 27 = person 端点权限码（27-init-identity-permissions：分层存储宪法 Wave 3/5）
        // 28 = 任务中心权限码（28-init-job-permissions：sysv1/jobs 管理端点）
        // 30 = 桥接域权限码（30-init-bridge-permissions：legacy ERP sidecar bridge 管理端点）
        // 31 = 工具提供方权限码（31-init-tool-provider-permissions：UTIS v1 统一工具集成控制面）
        val allowedSegments = (1..8) + (10..14) + 17 + (20..29) + 30 + 31
        names.forEach { name ->
            val num = name.substring(0, 2).toInt()
            assertTrue(num in allowedSegments, "data/$name 编号段非法（允许 01-08/10-14/17/20-29/30/31）")
        }
    }

    // ---------- helpers ----------

    private fun text(relative: String): String =
        changelogRoot.resolve(relative).toFile().readText()

    private fun includeFiles(content: String): List<String> =
        content.lineSequence()
            .map { it.trim() }
            .filter { it.startsWith("file: ") }
            .map { it.removePrefix("file: ").trim() }
            .toList()

    private fun domainDirs(): List<Path> {
        val migrations = changelogRoot.resolve("migrations")
        return Files.list(migrations).use { s -> s.filter { Files.isDirectory(it) }.toList().sorted() }
    }

    private fun dataDir(): Path = changelogRoot.resolve("data")

    private fun changelogRoot(): Path {
        val url = javaClass.classLoader.getResource("db/changelog/db.changelog-master.yaml")
            ?: error("classpath 下未找到 db/changelog/db.changelog-master.yaml")
        val root = Paths.get(url.toURI()).parent
        assertTrue(Files.isDirectory(root), "changelog 根目录应可在 classpath 上枚举: $root")
        return root
    }

    companion object {
        private val EXPECTED_DOMAIN_INDEXES = listOf(
            "01-tenant", "02-space", "03-identity", "04-organization",
            "05-application", "06-authn", "07-authz", "08-security",
            "09-audit", "10-connector", "11-notify", "12-system-config",
            "13-agent", "14-metadata", "15-sensitive", "16-ip-rule", "17-identity",
            "18-job", "19-authn-flow",
            "99-data-init"
        )
    }
}
