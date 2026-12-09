package net.uiam.server.liquibase

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * 建表契约（目录遍历驱动）：每张业务表 BIGINT 雪花 id + uuid 双列，
 * 禁止 autoIncrement 主键；每个 migration 文件自带双库 uuid property 前导块。
 *
 * 例外（无 uuid 列，不参与对外契约）：
 * - authn_oauth2_authorization_consents：Spring Authorization Server 兼容表（autoIncrement BIGINT）。
 * - metadata_attribute_role_permissions：纯关联表（attribute_id + role_id），无独立对外身份。
 * - uiam_app_templates：模板目录表（varchar code 自然键主键，平台级元数据，无对外 uuid 身份）。
 *
 * 纯 DDL 文件（如 addColumn，不含 createTable）不参与建表形状校验。
 */
class TableConventionContractTest {

    private val root: Path = javaClass.classLoader
        .getResource("db/changelog/db.changelog-master.yaml")
        ?.let { Path.of(it.toURI()).parent }
        ?: error("changelog not on classpath")

    private val migrations: List<Path> = Files.walk(root.resolve("migrations")).use { s ->
        s.filter { it.fileName.toString().endsWith(".yaml") }.toList().sorted()
    }

    private fun isUuidExempt(content: String) =
        content.contains("tableName: authn_oauth2_authorization_consents") ||
            content.contains("tableName: metadata_attribute_role_permissions") ||
            content.contains("tableName: uiam_app_templates")

    // 纯 DDL 文件（addColumn/索引等，不含 createTable）不做建表形状校验
    private fun isCreateTableFile(content: String) = content.contains("- createTable:")

    @Test
    fun `全部建表文件应声明 BIGINT id 与 uuid 双列`() {
        migrations.forEach { file ->
            val content = file.toFile().readText()
            if (isUuidExempt(content) || !isCreateTableFile(content)) {
                return@forEach // 例外表 / 纯 DDL 文件跳过
            }
            // 主键契约（雪花 id + uuid 双列）按"每张表"生效：仅校验含 createTable 的建表文件。
            // P6 起 migrations 下存在 addColumn 扩列文件（如 004-agent-identities-extend、
            // 005-tenant-quota-agents），扩列文件无独立 id/uuid 列，不在本断言范围。
            if (!content.contains("- createTable:")) {
                return@forEach
            }
            assertTrue(content.contains("name: id"), "${file.fileName} 应声明 id 列")
            assertTrue(content.contains("type: BIGINT"), "${file.fileName} 的 id 应为 BIGINT")
            assertFalse(content.contains("autoIncrement: true"), "${file.fileName} 不应使用自增主键")
            assertTrue(content.contains("name: uuid"), "${file.fileName} 应声明 uuid 列")
            assertTrue(
                content.contains("type: \"\${uuid.type}\""),
                "${file.fileName} 的 uuid 应使用 \${uuid.type} 双库插值"
            )
        }
    }

    @Test
    fun `每个 migration 文件应自带完整 uuid 双库 property 前导块`() {
        migrations.forEach { file ->
            val content = file.toFile().readText()
            if (isUuidExempt(content) || !isCreateTableFile(content)) {
                return@forEach // 例外表 / 纯 DDL 文件跳过
            }
            assertTrue(content.contains("value: uuid\n      dbms: postgresql") ||
                content.contains("value: uuid"), "${file.fileName} 应声明 pg 的 uuid.type")
            assertTrue(content.contains("value: char(36)"), "${file.fileName} 应声明 mysql 的 uuid.type")
            assertTrue(content.contains("value: uuidv7()"), "${file.fileName} 应声明 pg 的 uuid.default")
            assertTrue(content.contains("value: (UUID())"), "${file.fileName} 应声明 mysql 的 uuid.default")
        }
    }

    @Test
    fun `changeSet author 统一为 uiam 且不残留 validCheckSum`() {
        Files.walk(root).use { s ->
            s.filter { it.fileName.toString().endsWith(".yaml") }.forEach { file ->
                val content = file.toFile().readText()
                assertFalse(content.contains("validCheckSum"), "${file} 不应残留 validCheckSum")
                Regex("author:\\s*(\\S+)").findAll(content).forEach { m ->
                    assertEquals("uiam", m.groupValues[1], "${file.fileName} 的 author 应统一为 uiam")
                }
            }
        }
    }

    @Test
    fun `每张表只应创建一次且无退役残留表名`() {
        val allText = migrations.joinToString("\n") { it.toFile().readText() }
        // 字典域已被 metadata 树引擎取代，建表即删的死代码不得复活
        listOf("sys_dictionary_type", "sys_dictionary_data", "identity_custom_fields",
            "identity_custom_field_options", "identity_custom_field_role_permissions").forEach { legacy ->
            assertFalse(allText.contains("tableName: $legacy"), "不应出现退役表 $legacy")
        }
        // 每表恰好一个 createTable
        val createCounts = migrations.flatMap { f ->
            val c = f.toFile().readText()
            Regex("(?m)^\\s*- createTable:\\s*\\n\\s*tableName: ([a-z0-9_]+)").findAll(c)
                .map { it.groupValues[1] to f.fileName.toString() }
        }.groupingBy { it.first }.eachCount()
        createCounts.forEach { (table, count) ->
            assertEquals(1, count, "表 $table 被 createTable 了 $count 次")
        }
    }
}
