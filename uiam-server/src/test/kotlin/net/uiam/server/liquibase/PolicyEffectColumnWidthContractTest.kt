package net.uiam.server.liquibase

import net.uiam.authz.domain.enums.PolicyEffectEnum
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * effect 列宽契约（Relay-1 缺陷回归）：`PolicyEffectEnum` 携带第三个值 `REQUIRE_APPROVAL`
 * （15 字符），而建表时 `authz_abac_policies.effect` 与 `authz_acl_entries.effect` 均为
 * `VARCHAR(10)` —— 两库同样拒绝插入（MySQL "Data too long"、PG "value too long"）。
 *
 * 契约：加宽 changeSet（`013-abac-effect-widen`）必须存在、可从布线树达到，
 * 且两个表的 `effect` 列都经 `modifyDataType` 拿到能容纳全部枚举值的宽度。
 * 建表文件保持原样（已迁移库校验 checksum，不可改写），加宽以独立 changeSet 追加。
 *
 * 文本级断言（同包 sibling 风格）：从 `db.changelog-master.yaml` 走 include 树
 * （indexes 域索引逐层 include migrations 迁移文件），不改 Liquibase 运行时。
 */
class PolicyEffectColumnWidthContractTest {

    private val changelogRoot: Path = javaClass.classLoader
        .getResource("db/changelog/db.changelog-master.yaml")
        ?.let { Path.of(it.toURI()).parent }
        ?: error("classpath 下未找到 db/changelog/db.changelog-master.yaml")

    @Test
    fun `两个 effect 列应有容纳全部 PolicyEffectEnum 值的 modifyDataType 加宽`() {
        val requiredWidth = PolicyEffectEnum.entries.maxOf { it.name.length }
        EFFECT_TABLES.forEach { table ->
            val widths = modifyDataTypeWidths(table, "effect")
            assertTrue(
                widths.isNotEmpty(),
                "$table.effect 缺少 modifyDataType 加宽（PolicyEffectEnum 最长值需 $requiredWidth 字符）",
            )
            widths.forEach { width ->
                assertTrue(
                    width >= requiredWidth,
                    "$table.effect 加宽宽度 $width 不足以容纳 PolicyEffectEnum 最长值（$requiredWidth 字符）",
                )
            }
        }
    }

    @Test
    fun `013-abac-effect-widen 加宽文件应可从 indexes 07-authz 达到`() {
        val includes = includeFiles(text("indexes/07-authz.yaml"))
        assertTrue(
            WIDEN_FILE in includes,
            "indexes/07-authz.yaml 应 include 加宽文件 $WIDEN_FILE，实际=$includes",
        )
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

    /**
     * 从 master include 树可达的全部 changelog 文本中，收集目标表目标列的
     * modifyDataType 宽度（newDataType 的 VARCHAR(n) 中的 n）。
     */
    private fun modifyDataTypeWidths(table: String, column: String): List<Int> {
        return reachableChangelogTexts().flatMap { content -> modifyDataTypeWidths(content, table, column) }
    }

    private fun modifyDataTypeWidths(content: String, table: String, column: String): List<Int> {
        val widths = mutableListOf<Int>()
        val lines = content.lines()
        lines.forEachIndexed { index, line ->
            if (line.trim() == "- modifyDataType:") {
                // modifyDataType 块体：向下看 12 行（tableName/columnName/newDataType 相邻字段）
                val block = lines.drop(index + 1).take(12).joinToString("\n")
                val blockTable = Regex("""tableName:\s*(\S+)""").find(block)?.groupValues?.get(1)
                val blockColumn = Regex("""columnName:\s*(\S+)""").find(block)?.groupValues?.get(1)
                val blockType = Regex("""newDataType:\s*(\S+)""").find(block)?.groupValues?.get(1)
                if (blockTable == table && blockColumn == column && blockType != null) {
                    val width = Regex("""VARCHAR\((\d+)\)""").find(blockType.uppercase())
                        ?.groupValues?.get(1)?.toIntOrNull()
                    assertTrue(
                        width != null,
                        "$table.$column 的 modifyDataType newDataType 应为 VARCHAR(n)，实际=$blockType",
                    )
                    widths.add(width)
                }
            }
        }
        return widths
    }

    /** master 起的传递 include 闭包（indexes -> migrations/data），返回每个文件的文本 */
    private fun reachableChangelogTexts(): List<String> {
        val texts = mutableListOf<String>()
        val queue = ArrayDeque(listOf("db/changelog/db.changelog-master.yaml"))
        val visited = mutableSetOf<String>()
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            if (!visited.add(current)) continue
            val content = text(current.removePrefix("db/changelog/"))
            texts.add(content)
            includeFiles(content).forEach { queue.addLast(it) }
        }
        return texts
    }

    private companion object {
        val EFFECT_TABLES = listOf("authz_abac_policies", "authz_acl_entries")
        const val WIDEN_FILE = "db/changelog/migrations/07-authz/013-abac-effect-widen.yaml"
    }
}
