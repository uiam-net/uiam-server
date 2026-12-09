package net.uiam.server.contract

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

/**
 * 控制器业务失败出口守卫（R18，项目规则见 API 契约约定 §十六 / §十三 R7）。
 *
 * 2026-10-31 R6/R7 换接到 unilibs-rest 统一出口后，controller 里直接抛的
 * `IllegalArgumentException` / `IllegalStateException` / `require()` / `check()` / `error()`
 * 不再有映射，一律落入 500 `internal`——参数非法、资源不存在这类用户可触发的业务失败
 * 被报成服务器错误（R14 的 404、R10 的 406 均属此类）。规则：业务失败必须经
 * `throwError(ErrorCodeEnum, …)` 出明确的业务码；controller 内禁止抛会落 500 的裸异常。
 *
 * 范围说明：`NoSuchElementException` 由统一出口映射为 404 `not_found`（标准码，不落 500），
 * 不在本守卫的禁止范围；是否逐处换成资源专用码（如 role_not_found）按需另立任务——
 * 仅「跨租户/跨空间守卫需与查不到同形」的端点已对齐（R18 审查）。
 *
 * 唯一例外是**内部不变量**（正确数据下不可能发生的编程/数据错误，500 才是正确语义，
 * 且裸异常保留堆栈便于排障）：登记在 [internalInvariants]，按「文件 → 异常文案片段」放行。
 * 新增例外须在条目旁写明为何是内部不变量；不允许静默新增。
 */
class ControllerBusinessFailureContractTest {

    /**
     * 允许保留的裸异常：controller 登记键（见 [keyOf]）→ 该文件内允许的异常文案片段。
     *
     * 登记项必须同时满足：(1) 触发条件与请求内容无关，只可能是服务端数据/代码缺陷；
     * (2) 文案不向调用方泄露任何业务信息（裸异常走 500 兜底，detail 不出网）。
     *
     * 2026-12-02 R18 逐处核对的结论：保留下来的全部是同一类——按 uuid 查到记录后其雪花 id
     * （或刚写入的记录本身）为空。`id` 列非空、雪花 id 由服务端生成，正常数据下不可能发生。
     */
    private val internalInvariants: Map<String, Set<String>> = mapOf(
        // 认证：应用 / 密钥记录的雪花 id 为空；轮换后没有激活密钥
        "uiam-authn/uiam-authn-biz/authn/controller/ApplicationJwksController.kt" to setOf(
            "Application internal ID not available", "ApplicationKeyResp has no public key", "ApplicationKeyResp has no kid",
        ),
        "uiam-authn/uiam-authn-biz/authn/controller/ApplicationKeyController.kt" to setOf(
            "Application internal ID not available", "Rotation produced no active key",
        ),
        "uiam-authn/uiam-authn-biz/authn/controller/OAuth2ManagementController.kt" to setOf(
            "Application internal ID not available",
        ),
        // 授权 / 组织：角色、组织记录的雪花 id 为空
        "uiam-authz/uiam-authz-biz/authz/controller/tenant/RoleController.kt" to setOf("角色内部ID缺失"),
        "uiam-dept/uiam-dept-biz/dept/controller/OrganizationController.kt" to setOf("组织内部ID为空"),
        // 核心域：成员关系、空间、租户、模板、配置、Webhook 记录的雪花 id 为空；刚创建的成员关系查不到
        "uiam-core/uiam-core-biz/core/controller/tenant/TenantSessionController.kt" to setOf("成员关系内部ID不存在"),
        "uiam-core/uiam-core-biz/core/controller/tenant/SpaceController.kt" to setOf("空间内部ID缺失"),
        "uiam-core/uiam-core-biz/core/controller/system/WebhookController.kt" to setOf("Webhook 内部ID缺失"),
        "uiam-core/uiam-core-biz/core/controller/system/TenantController.kt" to setOf("租户内部ID缺失"),
        "uiam-core/uiam-core-biz/core/controller/system/PositionAccountController.kt" to setOf(
            "刚创建的 Membership 查不到", "岗位账号内部ID缺失", "转移记录 UUID 为空",
        ),
        "uiam-core/uiam-core-biz/core/controller/system/NotifyTemplateController.kt" to setOf("模板内部ID缺失"),
        "uiam-core/uiam-core-biz/core/controller/system/SystemConfigController.kt" to setOf("配置内部ID缺失"),
        "uiam-core/uiam-core-biz/core/controller/system/ExternalMemberController.kt" to setOf("刚创建的 Membership 查不到"),
    )

    /** 扫到的 controller 少于这个数即判定守卫空转（当前全仓 100+ 个） */
    private val MIN_EXPECTED_CONTROLLERS = 30

    /**
     * 裸业务失败的全部形态：显式 throw 与 Kotlin 前置条件函数。
     *
     * 全限定写法一并覆盖（`java.lang.IllegalStateException` / `kotlin.require`）——R18 收尾时
     * `AuditLogController` 的两处越权判定正是带着 `java.lang.` 前缀漏过了简版正则。
     * `fun check(` 端点声明与 `xxx.check(` / `logger.error(` 成员调用不算。
     */
    private val rawFailure = Regex(
        """throw\s+(?:java\.lang\.)?Illegal(Argument|State)Exception\(|""" +
            """(?<!fun )(?<!\.)(?:kotlin\.)?\b(require|check|error|requireNotNull|checkNotNull)\("""
    )

    private val repoRoot: File
        get() = generateSequence(File(System.getProperty("user.dir"))) { it.parentFile }
            .firstOrNull { File(it, "settings.gradle.kts").isFile }
            ?: error("找不到仓库根（settings.gradle.kts）")

    /**
     * 全部 controller 主源码文件。仓库自身的 `.worktrees/` 是历史 worktree 检出，不参与本仓构建；
     * 必须按**相对仓库根**的路径排除——本测试自身也可能在 `.worktrees/` 下的某个检出里运行，
     * 按绝对路径排除会把被测代码一并排掉，守卫变成空转。
     */
    private fun controllerSources(): List<Pair<File, String>> {
        val root = repoRoot
        return root.walkTopDown()
            .filter { it.isFile && it.extension == "kt" && it.name.endsWith("Controller.kt") }
            .filter { !it.path.contains("${File.separator}build${File.separator}") }
            .map { it to it.relativeTo(root).path }
            .filter { (_, rel) -> !rel.startsWith(".worktrees") && "/src/main/kotlin/" in "/$rel" }
            .toList()
    }

    /** 登记键：模块目录 + 包内路径。只用文件名会让跨模块同名文件互相放行。 */
    private fun keyOf(rel: String): String {
        val normalized = rel.replace(File.separatorChar, '/')
        return normalized.substringBefore("/src/main/kotlin/") + "/" + normalized.substringAfter("/net/uiam/")
    }

    @Test
    fun `controllers must throw business failures via throwError`() {
        val sources = controllerSources()
        assertTrue(
            sources.size >= MIN_EXPECTED_CONTROLLERS,
            "守卫空转：只扫描到 ${sources.size} 个 controller 源码（预期不少于 $MIN_EXPECTED_CONTROLLERS），请检查 controllerSources() 的路径过滤",
        )

        val violations = mutableListOf<String>()
        sources.forEach { (file, rel) ->
            val allowed = internalInvariants[keyOf(rel)].orEmpty()
            file.readLines().forEachIndexed { idx, line ->
                if (!rawFailure.containsMatchIn(line)) return@forEachIndexed
                if (allowed.any { it in line }) return@forEachIndexed
                violations += "$rel:${idx + 1}: ${line.trim()}"
            }
        }

        assertTrue(
            violations.isEmpty(),
            "controller 内出现裸业务失败异常（应改为 throwError(ErrorCodeEnum, …)，确属内部不变量的登记进 internalInvariants）：\n" +
                violations.joinToString("\n"),
        )
    }

    @Test
    fun `allow-listed invariants must still exist`() {
        val sourcesByKey = controllerSources().groupBy { (_, rel) -> keyOf(rel) }

        val stale = internalInvariants.flatMap { (key, markers) ->
            val files = sourcesByKey[key].orEmpty().map { (file, _) -> file }
            markers.filter { marker -> files.none { it.readText().contains(marker) } }
                .map { "$key → \"$it\"" }
        }

        assertTrue(stale.isEmpty(), "internalInvariants 里存在已失效的登记（对应代码已改动，请同步删除）：\n${stale.joinToString("\n")}")
    }
}
