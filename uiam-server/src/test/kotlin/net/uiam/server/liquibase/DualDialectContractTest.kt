package net.uiam.server.liquibase

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * 双库（MySQL + PostgreSQL）契约：种子 upsert 必须拆 dbms 守卫的两个 changeSet
 * （MySQL INSERT IGNORE + 1/0 布尔；PG ON CONFLICT DO NOTHING + TRUE/FALSE）；
 * 使用 \${json.type} 的文件必须声明 jsonb/JSON 双值；PG-only GIN 索引须有 MySQL 跳过分支。
 */
class DualDialectContractTest {

    private val root: Path = javaClass.classLoader
        .getResource("db/changelog/db.changelog-master.yaml")
        ?.let { Path.of(it.toURI()).parent }
        ?: error("changelog not on classpath")

    @Test
    fun `每个种子文件应有 mysql 与 pg 两个守卫分支`() {
        dataYamls().forEach { file ->
            val content = file.toFile().readText()
            assertTrue(content.contains("type: mysql"), "${file.fileName} 缺少 mysql 守卫分支")
            assertTrue(content.contains("type: postgresql"), "${file.fileName} 缺少 postgresql 守卫分支")
            assertTrue(content.contains("INSERT IGNORE"), "${file.fileName} mysql 分支应使用 INSERT IGNORE")
            assertTrue(content.contains("ON CONFLICT"), "${file.fileName} pg 分支应使用 ON CONFLICT")
        }
    }

    @Test
    fun `使用 json 点类型的文件应声明 jsonb 与 JSON 双值`() {
        Files.walk(root.resolve("migrations")).use { s ->
            s.filter { it.fileName.toString().endsWith(".yaml") }.forEach { file ->
                val content = file.toFile().readText()
                if (content.contains("\"\${json.type}\"")) {
                    assertTrue(content.contains("value: jsonb"), "${file.fileName} 应声明 pg 的 json.type=jsonb")
                    assertTrue(content.contains("value: JSON"), "${file.fileName} 应声明 mysql 的 json.type=JSON")
                }
            }
        }
    }

    @Test
    fun `memberships extensions 的 GIN 索引应为 PG-only 且 MySQL 标记跳过`() {
        val content = root.resolve("migrations/03-identity/002-identity-memberships-create.yaml").toFile().readText()
        assertTrue(content.contains("idx_memberships_extensions_gin"), "应有 GIN 索引")
        assertTrue(content.contains("USING GIN"), "GIN 索引应使用原生 PG 语法")
        assertTrue(
            content.contains("002-identity-memberships-extensions-gin-pg") &&
                content.contains("002-identity-memberships-extensions-gin-mysql-markran"),
            "GIN 索引应有 pg 执行 + mysql MARK_RAN 双分支"
        )
    }

    @Test
    fun `oauth2 authorizations 应内联 token hash 检索列与索引`() {
        val content = root.resolve("migrations/06-authn/001-oauth2-authorization-create.yaml").toFile().readText()
        assertTrue(content.contains("name: access_token_hash"), "应含 access_token_hash 列")
        assertTrue(content.contains("name: refresh_token_hash"), "应含 refresh_token_hash 列")
        assertTrue(content.contains("idx_oauth2_authz_access_token_hash"), "应含 hash 检索索引")
        // 历史回填 changeSet（SHA2/encode(sha256...)) 不应出现在全新安装 changelog 里
        assertTrue(!content.contains("SHA2"), "不应残留历史数据回填 SQL")
    }

    private fun dataYamls(): List<Path> = Files.list(root.resolve("data")).use { s ->
        s.filter { it.fileName.toString().endsWith(".yaml") }.toList().sorted()
    }
}
