package net.uiam.server.liquibase

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * 权限 path/method 绑定契约（permission-path-bindings S4，
 * * 规则与种子数据同源。
 *
 * 系统预置权限的 path/method 是 authz_api_usage（S2 观察型使用事实）读时 join 的右侧，
 * 因此绑定必须满足：归一化形态（变量段仅 {id}）、(method, path) 全局唯一、菜单不绑、
 * mysql/pg 双分支逐行一致。文本级校验，沿用本目录契约测试惯例（无 YAML 解析依赖）。
 *
 * 另含角色权限矩阵种子契约（permission-gate 收敛 Task 2，data/25）：三内置角色
 * （system_admin/tenant_admin/space_admin）的 authz_role_permissions 绑定行数
 * 必须与权限种子的类别分布严格一致（快照 + 派生双向校验），tenant_admin 绑定集
 * 不得含 system 类别码。
 */
class PermissionPathBindingContractTest {

    private val root: Path = javaClass.classLoader
        .getResource("db/changelog/db.changelog-master.yaml")
        ?.let { Path.of(it.toURI()).parent }
        ?: error("changelog not on classpath")

    private val permissionFiles = listOf(
        "01-init-system-permissions.yaml",
        "02-init-space-permissions.yaml",
        "03-init-tenant-permissions.yaml",
        "04-init-feature-permissions.yaml",
        "05-init-attribute-permissions.yaml",
        "23-init-tenant-provisioner.yaml",
        "26-init-p12-permissions.yaml",
    )

    /** 各文件权限行数（distinct id；04 已移除撞码死行 100018，含 P16 三行；26 为 P12 60 新码 + P12.1 增量 3 码） */
    private val expectedRows = mapOf(
        "01-init-system-permissions.yaml" to 14,
        "02-init-space-permissions.yaml" to 39,
        "03-init-tenant-permissions.yaml" to 21,
        "04-init-feature-permissions.yaml" to 63,
        "05-init-attribute-permissions.yaml" to 11,
        "23-init-tenant-provisioner.yaml" to 1,
        "26-init-p12-permissions.yaml" to 63,
    )

    /** 绑定总数快照（spec §3；新增/调整绑定时同步本值） */
    private val expectedBindings = 97

    // ==================== 角色权限矩阵种子（data/25，permission-gate 收敛 Task 2） ====================

    private val matrixFile = "25-init-role-permission-matrix.yaml"

    /**
     * 三内置角色绑定行数快照（须与权限种子的类别分布双向一致）：
     * system_admin=全量基线（findAllActive 面）、tenant_admin=非 system、space_admin=space。
     * 基线权限增删时，本快照与 25 号种子 comment 的行数须一并同步。
     * P12 批次（26 号种子 60 新码 + 幂等重绑）后 209/157/101；P12.1 增量（T8 守卫裁决
     * 补标 3 个 user_group 管理码）后：system_admin 212、tenant_admin 157、space_admin 不变。
     */
    private val expectedMatrixRows = mapOf(
        "system_admin" to 212,
        "tenant_admin" to 157,
        "space_admin" to 101,
    )

    private data class PermRow(
        val id: Long,
        val code: String,
        val method: String?,
        val path: String?,
        val type: String,
        val category: String,
    )

    /**
     * 行前缀：id, uuid, 0, NULL, code, name, description, resource_type, action,
     * path, method, type, category, status —— 值序与列序一致（path 在前）；
     * 分隔符宽松（兼容 data/23 多行元组）。
     */
    private val row = Regex(
        """\((\d+),\s*'[0-9a-f-]{36}',\s*0,\s*NULL,\s*'([^']+)',\s*'[^']*',\s*'[^']*',""" +
            """\s*'[^']*',\s*'[^']*',\s*(NULL|'[^']*'),\s*(NULL|'(?:GET|POST|PUT|DELETE|PATCH)'),\s*'(api|menu|button)',\s*'([a-z_]+)',\s*1,"""
    )

    /** 归一化模板形态：每段为字面量或恰为 {id}（禁止 {uuid}/{deviceType} 等声明名） */
    private val templateForm = Regex("""^(/[^/{}\s]+|/\{id\})+$""")

    private fun dequote(v: String): String? = if (v == "NULL") null else v.removeSurrounding("'")

    private fun parse(text: String): List<PermRow> =
        row.findAll(text).map { m ->
            PermRow(
                id = m.groupValues[1].toLong(),
                code = m.groupValues[2],
                path = dequote(m.groupValues[3]),
                method = dequote(m.groupValues[4]),
                type = m.groupValues[5],
                category = m.groupValues[6],
            )
        }.toList()

    private fun readFile(name: String): String = root.resolve("data/$name").toFile().readText()

    /** 按 changeSet 切块并归并方言（04 含主 + P16 两对 changeSet） */
    private fun dialectTexts(name: String): Pair<String, String> {
        val chunks = readFile(name).split(Regex("\n\\s*- changeSet:")).drop(1)
        assertTrue(chunks.isNotEmpty(), "$name 未解析出 changeSet")
        val mysql = chunks.filter { it.contains("type: mysql") }.joinToString("\n")
        val pg = chunks.filter { it.contains("type: postgresql") }.joinToString("\n")
        assertTrue(mysql.isNotBlank() && pg.isNotBlank(), "$name 缺少 mysql/pg 分支")
        return mysql to pg
    }

    @Test
    fun `行数快照与全行可解析`() {
        permissionFiles.forEach { name ->
            val (mysql, pg) = dialectTexts(name)
            val mysqlRows = parse(mysql)
            assertEquals(expectedRows.getValue(name), mysqlRows.size, "$name mysql 分支行数")
            assertEquals(mysqlRows.map { it.id }, parse(pg).map { it.id }, "$name mysql/pg 行序不一致")
        }
    }

    @Test
    fun `mysql 与 pg 分支绑定逐行一致`() {
        permissionFiles.forEach { name ->
            val (mysql, pg) = dialectTexts(name)
            val mysqlBindings = parse(mysql).associate { it.id to (it.method to it.path) }
            val pgBindings = parse(pg).associate { it.id to (it.method to it.path) }
            assertEquals(mysqlBindings, pgBindings, "$name 双库绑定漂移")
        }
    }

    @Test
    fun `绑定格式契约`() {
        allRows().forEach { p ->
            assertEquals(
                p.path != null,
                p.method != null,
                "${p.code} path/method 必须同空同非空",
            )
            p.path?.let { path ->
                assertTrue(path.length <= 255, "${p.code} path 超长: $path")
                assertTrue(
                    templateForm.matches(path),
                    "${p.code} path 非归一化模板形态（变量段只允许 {id}）: $path",
                )
            }
        }
    }

    @Test
    fun `menu 类型不得绑定端点`() {
        allRows().filter { it.type == "menu" }.forEach { p ->
            assertEquals(null, p.path, "menu 权限 ${p.code} 不应绑定 API 端点")
        }
    }

    @Test
    fun `method 与 path 组合全局唯一`() {
        val conflicts = allRows()
            .filter { it.path != null }
            .groupBy { it.method to it.path }
            .filterValues { rows -> rows.map { it.id }.distinct().size > 1 }
        assertTrue(conflicts.isEmpty(), "存在 (method, path) 多权限复用: $conflicts")
    }

    @Test
    fun `绑定总数快照`() {
        val bound = allRows().filter { it.path != null }.map { it.id }.distinct()
        assertEquals(expectedBindings, bound.size, "绑定总数（spec §3 表）")
    }

    @Test
    fun `哨兵绑定`() {
        val byId = allRows().filter { it.path != null }.associate { it.id to (it.method to it.path) }
        // permission-gate 试点（P12）引用的权限码必须可归因
        assertEquals("GET" to "/sysv1/audit-logs", byId[100007L])
        // 租户开通器角色契约（data/23）
        assertEquals("POST" to "/sysv1/tenants/provision", byId[100020L])
        // S2 采集主面
        assertEquals("GET" to "/admv1/users", byId[300004L])
        // P16 风险画像（增量 2 种子）
        assertEquals("POST" to "/admv1/risk-profiles/{id}/recalculate", byId[300095L])
    }

    // ==================== 角色权限矩阵种子断言（data/25） ====================

    @Test
    fun `角色矩阵行数快照与权限类别分布一致`() {
        val categories = baselineRows().map { it.category }
        assertEquals(
            expectedMatrixRows.getValue("system_admin"),
            categories.size,
            "system_admin 绑定集 == 全部基线权限（与 findAllActive 的 scope 展开面一致）",
        )
        assertEquals(
            expectedMatrixRows.getValue("tenant_admin"),
            categories.count { it != "system" },
            "tenant_admin 绑定集 == 非 system 类别权限（tenant scope 类别收窄面）",
        )
        assertEquals(
            expectedMatrixRows.getValue("space_admin"),
            categories.count { it == "space" },
            "space_admin 绑定集 == space 类别权限（space scope 面）",
        )
    }

    @Test
    fun `tenant_admin 绑定集不含 system 类别码`() {
        val tenantChunks = matrixChunks().filter { it.contains("'tenant_admin'") }
        assertEquals(2, tenantChunks.size, "tenant_admin 应有 mysql/pg 两个 changeSet")
        tenantChunks.forEach { chunk ->
            assertTrue(
                Regex("""p\.category\s*<>\s*'system'""").containsMatchIn(chunk),
                "tenant_admin 分支必须带 p.category <> 'system' 谓词（类别收窄语义）",
            )
        }
        // 数据层佐证：基线 system 类别码存在（system:tenant:* / system:config:* / menu:* 等），
        // 其数量与 tenant_admin 绑定集之差即全量快照（P12.1 后：212 - 55 = 157）
        val systemCount = baselineRows().count { it.category == "system" }
        assertTrue(systemCount > 0, "基线应存在 system 类别权限")
        assertEquals(
            expectedMatrixRows.getValue("system_admin") - systemCount,
            expectedMatrixRows.getValue("tenant_admin"),
            "tenant_admin 快照应等于全量减 system 类别",
        )
    }

    @Test
    fun `角色矩阵类别谓词与角色锚定契约`() {
        matrixChunks().forEach { chunk ->
            val role = listOf("system_admin", "tenant_admin", "space_admin").first { chunk.contains("'$it'") }
            // 角色锚定：模板行必须限定平台基线（tenant_id=0）
            assertTrue(chunk.contains("WHERE r.code = '$role'"), "$role 分支应按 code 锚定角色")
            assertEquals(
                2,
                Regex("""\btenant_id\s*=\s*0\b""").findAll(chunk).count(),
                "$role 分支应同时限定 r.tenant_id=0 与 p.tenant_id=0",
            )
            // 活跃面：role/permission 双侧 deleted_at 过滤（对齐 findAllActive 的 deleted_at IS NULL）
            assertEquals(
                2,
                Regex("""deleted_at IS NULL""").findAll(chunk).count(),
                "$role 分支应对角色与权限双侧过滤 deleted_at",
            )
            // 类别谓词：system_admin 全类别（无 category 过滤）；tenant_admin 排除 system；space_admin 仅 space
            when (role) {
                "system_admin" -> assertFalse(chunk.contains("category"), "system_admin 分支不应有类别过滤（全量面）")
                "tenant_admin" -> assertTrue(chunk.contains("p.category <> 'system'"), "tenant_admin 应排除 system 类别")
                "space_admin" -> assertTrue(chunk.contains("p.category = 'space'"), "space_admin 应仅绑定 space 类别")
            }
        }
    }

    @Test
    fun `角色矩阵幂等守卫与双库分支语义一致`() {
        listOf("system_admin", "tenant_admin", "space_admin").forEach { role ->
            val mysql = matrixChunks().first { it.contains("'$role'") && it.contains("type: mysql") }
            val pg = matrixChunks().first { it.contains("'$role'") && it.contains("type: postgresql") }
            assertTrue(mysql.contains("INSERT IGNORE"), "$role mysql 分支应 INSERT IGNORE（行级幂等）")
            assertTrue(pg.contains("ON CONFLICT DO NOTHING"), "$role pg 分支应 ON CONFLICT DO NOTHING（行级幂等）")
            assertEquals(normalizedDialectSql(mysql), normalizedDialectSql(pg), "$role mysql/pg 分支 SQL 语义漂移")
        }
    }

    /**
     * 提取 changeSet 的 SQL 块并抹平双库已知的三个差异点：
     * INSERT IGNORE（mysql 幂等）/ ON CONFLICT DO NOTHING（pg 幂等）/ ::uuid（pg 目标类型收口，
     * text→uuid 无隐式赋值 cast，mysql 无 :: 语法）。
     *
     * 注意盲区：本对比只能保证两侧 SQL 文本语义同源，无法验证类型合法性——
     * 例如 ::uuid 漏写或写错列名，文本比对依然绿；目标类型是否可 cast 只能靠真实
     * PG migrate（或等价 psql 执行）验证。
     */
    private fun normalizedDialectSql(chunk: String): String =
        chunk.substringAfter("sql: |")
            .replace("INSERT IGNORE INTO", "INSERT INTO")
            .replace("ON CONFLICT DO NOTHING", "")
            .replace("::uuid", "")
            .replace(";", "")
            .lines()
            .joinToString(" ") { it.trim() }
            .replace(Regex("\\s+"), " ")
            .trim()

    /** 按 changeSet 切块解析 25 号矩阵种子（3 角色 × 双库 = 6 块） */
    private fun matrixChunks(): List<String> {
        val chunks = readFile(matrixFile).split(Regex("\n\\s*- changeSet:")).drop(1)
        assertEquals(6, chunks.size, "矩阵种子应为 3 角色 × 双库共 6 个 changeSet")
        return chunks
    }

    /** 基线权限行（id 去重——allRows 双库各出现一次） */
    private fun baselineRows(): List<PermRow> = allRows().distinctBy { it.id }

    private fun allRows(): List<PermRow> =
        permissionFiles.flatMap { name -> parse(readFile(name)) }
            .also { rows ->
                // 每个 id 恰好 mysql/pg 各一次
                val byId = rows.groupBy { it.id }
                assertTrue(
                    byId.values.all { it.size == 2 },
                    "权限行应在双分支各出现一次: ${byId.filterValues { it.size != 2 }.keys}",
                )
                assertEquals(
                    expectedRows.values.sum(),
                    byId.keys.size,
                    "distinct 权限行总数",
                )
            }
}
