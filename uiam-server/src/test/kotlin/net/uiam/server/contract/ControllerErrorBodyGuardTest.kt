package net.uiam.server.contract

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.http.HttpStatus
import java.io.File

/**
 * 控制器错误出口守卫（R6 problem+json 单一出口，2026-10-31；项目规则见 API 契约约定 §十三）。
 *
 * 统一错误出口 [tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice] 是唯一出口：业务失败经
 * `throwError(ErrorCodeEnum, …)` 抛出，由出口序列化成 problem+json。控制器里就地 `return` 一个
 * 手写的错误体（`ResponseEntity.status(404).body(mapOf("error" to …))`、`badRequest()`、
 * `sendError()`…）是并行的第二套错误契约——同一类失败两种形状，调用方拿不到业务码；
 * R18 只收了裸异常，这类手写体漏过（`GatewayAdminController` 的 404 map 与吞异常的 500 分支）。
 *
 * 规则：`*Controller.kt` 内禁止手写错误响应。唯一例外是**自带协议契约的端点**——错误体形状由
 * 外部协议或消费方规定，不由本系统选择：登记在 [protocolEndpoints]，每条写明契约对象。
 */
class ControllerErrorBodyGuardTest {

    /**
     * 允许手写错误响应的控制器：文件名 → 理由。
     *
     * 登记项必须满足：错误体的形状由外部协议 / 消费方规定（OAuth2 / RFC 7591 / MCP JSON-RPC /
     * 网关决策的 fail-closed），改成本系统 problem+json 反而会破坏互通。
     */
    private val protocolEndpoints: Map<String, String> = mapOf(
        // oauth2-proxy 这类反向代理消费的 RFC 6750 userinfo：{error, error_description} 是协议体
        "HeaderUserinfoController.kt" to "RFC 6750 userinfo 协议端点（oauth2-proxy 消费）",
        // RFC 7591 动态注册：OAuth2 注册端点错误响应 {error, error_description}
        "OidcDynamicRegistrationController.kt" to "RFC 7591 动态注册协议端点",
        // 应用级认证（RFC 9728 CIBA 等）：OAuth2 风格错误体，未落地的能力回 not_implemented
        "ApplicationLevelAuthController.kt" to "OAuth2 应用级认证协议端点",
        // MCP Streamable HTTP：JSON-RPC 2.0 错误对象、无会话 404 是协议规定
        "McpServerController.kt" to "MCP JSON-RPC 2.0 协议端点",
        // 网关 ext_authz 决策端点：消费方是网关，fail-closed（任何意外都不放行）是契约本身（spec §9）
        "DecisionController.kt" to "网关 ext_authz 决策端点（fail-closed 契约）",
    )

    /** 少于这个数即判定守卫空转（当前全仓 100+ 个控制器） */
    private val MIN_EXPECTED_CONTROLLERS = 100

    /** `ResponseEntity.status(404)` / `ResponseEntity.status(HttpStatus.NOT_FOUND)`：就地指定状态码（是否错误码由 [isHandWrittenError] 判定） */
    private val explicitStatus = Regex("""ResponseEntity\.status\(\s*(4\d\d|5\d\d|HttpStatus\.[A-Z_]+)\s*\)""")

    /** 便捷错误构造、Servlet 容器错误页、手写响应体；`"code" to 4xx/5xx` 与 `"msg" to` 是已退役的 `{code,msg}` 形态 */
    private val handWrittenError = Regex(
        """ResponseEntity\.(badRequest|notFound|unauthorized|forbidden|conflict|internalServerError|serviceUnavailable|tooManyRequests)\(""" +
            """|\.sendError\(|\.getWriter\(\)\.write\(|""" +
            """"error"\s+to\s+|""" +
            """"code"\s+to\s+[45]\d\d|""" +
            """"msg"\s+to\s+"""
    )

    /**
     * 手写错误响应的全部形态：就地 4xx/5xx 状态 + 便捷构造 + Servlet 容器错误页 + 手写响应体。
     * 3xx 重定向（`ResponseEntity.status(HttpStatus.FOUND)`）是正常流程，不算。
     */
    private fun isHandWrittenError(code: String): Boolean {
        if (handWrittenError.containsMatchIn(code)) return true
        return explicitStatus.findAll(code).any { match ->
            val argument = match.groupValues[1]
            argument[0] in "45" || runCatching { HttpStatus.valueOf(argument.substringAfter("HttpStatus.")).isError }.getOrDefault(false)
        }
    }

    private val repoRoot: File
        get() = generateSequence(File(System.getProperty("user.dir"))) { it.parentFile }
            .firstOrNull { File(it, "settings.gradle.kts").isFile }
            ?: error("找不到仓库根（settings.gradle.kts）")

    /**
     * 全部 controller 主源码文件。仓库自身的 `.worktrees/` 不参与本仓构建，按**相对仓库根**排除——
     * 本测试可能在某个 worktree 检出里运行，按绝对路径排除会把被测代码一并排掉。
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

    @Test
    fun `controllers must not hand-write error responses`() {
        val sources = controllerSources()
        assertTrue(
            sources.size >= MIN_EXPECTED_CONTROLLERS,
            "守卫空转：只扫描到 ${sources.size} 个 controller 源码（预期不少于 $MIN_EXPECTED_CONTROLLERS），请检查 controllerSources() 的路径过滤",
        )

        val violations = mutableListOf<String>()
        sources.forEach { (file, rel) ->
            if (protocolEndpoints.containsKey(file.name)) return@forEach
            val rawLines = file.readLines()
            rawLines.zip(KotlinSourceLines.strip(rawLines)).forEachIndexed { idx, (raw, code) ->
                if (!isHandWrittenError(code)) return@forEachIndexed
                violations += "$rel:${idx + 1}: ${raw.trim()}"
            }
        }

        assertTrue(
            violations.isEmpty(),
            "controller 内出现手写错误响应（应改为 throwError(ErrorCodeEnum, …) 交给统一错误出口；确属协议端点的登记进 protocolEndpoints）：\n" +
                violations.joinToString("\n"),
        )
    }

    @Test
    fun `allow-listed protocol endpoints must still exist`() {
        val names = controllerSources().map { (file, _) -> file.name }.toSet()
        val stale = protocolEndpoints.keys.filter { it !in names }
        assertTrue(stale.isEmpty(), "protocolEndpoints 里存在已失效的登记（文件已改名或删除，请同步删除）：\n${stale.joinToString("\n")}")
    }
}
