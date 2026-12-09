package net.uiam.server.contract

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.assertTrue
import java.io.File

/**
 * Jackson 2 禁用守卫（项目规则：JSON 栈只允许 Jackson 3 / tools.jackson）。
 *
 * 扫描本仓库全部模块的 `src/main` 与 `src/test` Kotlin 源码，禁止出现 Jackson 2 的
 * databind/core/module/datatype/dataformat 引用（`com.fasterxml.jackson.annotation`
 * 除外——它是 Jackson 3 官方注解栈，tools.jackson 仍消费 2.x 注解包）。
 *
 * 历史：2026-09-09 AppTemplateResp 的 Jackson2 JsonNode 在 Jackson3 序列化器下输出
 * isXxx() 元属性垃圾，暴露了双栈混用风险；此后全仓迁移至 tools.jackson，本测试防回潮。
 *
 * 兼容写法白名单（如出现需逐案评审，不允许静默新增）：
 * - 无（当前零引用）。
 */
class NoJackson2SourceGuardTest {

    private val bannedImport = Regex(
        """import\s+com\.fasterxml\.jackson\.(databind|core|module|datatype|jsr310|dataformat|jr310)\b""",
    )

    /** Jackson 2 专属 API 的特征 token（防止全限定名/静态工具绕过 import 扫描） */
    private val bannedTokens = listOf(
        "SecurityJackson2Modules",
        "OAuth2AuthorizationServerJackson2Module",
        "Jackson2ObjectMapperBuilder",
        "MappingJackson2HttpMessageConverter",
        "jacksonObjectMapper()", // jackson-module-kotlin 2.x 入口（3.x 用 JsonMapper.builder()）
    )

    /** 扫到的 src 目录少于这个数即判定守卫空转（当前全仓 40+ 个模块各一个） */
    private val MIN_EXPECTED_SRC_ROOTS = 20

    private val repoRoot: File
        get() = generateSequence(File(System.getProperty("user.dir"))) { it.parentFile }
            .firstOrNull { File(it, "settings.gradle.kts").isFile }
            ?: error("找不到仓库根（settings.gradle.kts）")

    @Test
    fun `sources must not reference Jackson 2`() {
        val violations = mutableListOf<String>()
        val self = File(System.getProperty("user.dir")).resolve(
            "src/test/kotlin/net/uiam/server/contract/NoJackson2SourceGuardTest.kt"
        )

        // .worktrees/ 是历史 worktree 检出，不参与本仓构建，不在守卫范围。
        // 必须按**相对仓库根**的路径排除：本测试自身可能在 .worktrees/ 下的某个检出里运行，
        // 按绝对路径排除会把被测代码一并排掉，守卫变成空转（2026-12-02 修复）。
        val srcRoots = repoRoot.walkTopDown()
            .filter { it.isDirectory && it.name == "src" }
            .filter { it.parentFile?.name !in listOf("build", "bin") }
            .filter { !it.relativeTo(repoRoot).path.startsWith(".worktrees") }
            .filter { !it.path.contains("${File.separator}test-resources") }
            .toList()
        assertTrue(srcRoots.size >= MIN_EXPECTED_SRC_ROOTS, "守卫空转：只扫描到 ${srcRoots.size} 个 src 目录（预期不少于 $MIN_EXPECTED_SRC_ROOTS）")

        for (src in srcRoots) {
            src.walkTopDown()
                .filter { it.isFile && it.extension == "kt" }
                .filter { it != self } // 守卫自身的禁用 token 字符串字面量不算引用
                .forEach { file ->
                    val text = file.readText()
                    val rel = file.relativeTo(repoRoot).path
                    text.lines().forEachIndexed { idx, line ->
                        if (bannedImport.containsMatchIn(line)) {
                            violations += "$rel:${idx + 1}: $line"
                        }
                    }
                    bannedTokens.forEach { token ->
                        if (token in text) violations += "$rel: token '$token'"
                    }
                }
        }

        assertTrue(violations.isEmpty(), "发现 Jackson 2 引用（项目仅允许 tools.jackson）：\n${violations.joinToString("\n")}")
    }
}
