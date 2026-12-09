package net.uiam.server.contract

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

/**
 * 禁止标量类型 `@Bean` 守卫（Task 16，回归根因 1）。
 *
 * 规则：全部模块 `src/main/kotlin` 下，`@Bean` 函数 / 方法声明的返回类型不得是
 * `String` 或 JVM 基本类型 / 包装类型（`Boolean` / `Int` / `Long` / `Double` / `Char`）。
 *
 * 理由：Spring 对 Kotlin 主构造器**带默认值的参数**按类型自动装配——上下文里只要存在
 * 一个匹配类型的 bean，`MfaProperties(totpAlgorithm: String = "HmacSHA1", …)` 这类
 * `@ConfigurationProperties` / `@Component` 构造参数就会被该 bean 覆盖默认值。
 * 2026-12-06 实证（Task 16）：`BridgeTunnelRouterConfig` 把隧道节点 id 注册成应用上下文
 * 第一个 `String` bean，`MfaProperties.totpAlgorithm` 被注入成 `"uiam-bridge-…"`，
 * `TotpUtil` 的 `Mac.getInstance` 抛 `NoSuchAlgorithmException`，TOTP activate 全量 500。
 * 修复裁决：**修因不修果**——`String` bean 撤掉，进程随机值（如隧道节点 id）在 @Bean
 * 工厂方法内部直接构造，路由器仍以构造器实参收取，不碰任何 `MfaProperties` / yml。
 *
 * 检测方式：逐行扫描（注释经 [KotlinSourceLines.strip] 去除）`@Bean` 注解行 → 向后找
 * `fun` 声明行（中间允许夹其他注解）→ 累积签名至参数括号闭合 → 取 `)` 后显式 `: Type`
 * 声明，按简单名比对标量集合。
 *
 * 已知局限：表达式体推断返回类型（`fun x() = "str"`）与 `@Bean val` 属性不在检测范围
 * （全仓 50 处 @Bean fun 均显式声明返回类型，现行写法无盲区）；Java 源码无 @Bean。
 */
class NoScalarBeanSourceGuardTest {

    /** 禁止作为 @Bean 返回类型的标量简单名（String + JVM 基本类型 / 包装类型） */
    private val scalarBeanTypes = setOf("String", "Boolean", "Int", "Long", "Double", "Char")

    /** `@Bean` 注解行（允许 `@Bean("name")` 指名形式） */
    private val beanAnnotation = Regex("""^\s*@Bean(\s*\(|\s*$)""")

    /** fun 声明行上的函数名 */
    private val funName = Regex("""\bfun\s+(?:<[^>]*>\s*)?([A-Za-z_]\w*)""")

    /** 声明返回类型：参数括号闭合后的 `: Type` 前缀 */
    private val declaredReturnType = Regex("""^\s*:\s*([A-Za-z_][\w.]*)""")

    /** @Bean 注解到 fun 声明之间允许的间隔行数上限（中间夹 @Primary / @ConditionalOnProperty 等注解） */
    private val MAX_ANNOTATION_GAP = 15

    /** 签名累积行数上限（长参数列表的 @Bean 工厂方法，如 FlowEngineConfiguration.flowEngine 23 个参数） */
    private val MAX_SIGNATURE_LINES = 60

    /** 扫到的主源码文件少于这个数即判定守卫空转（当前全仓 1100+ 个） */
    private val MIN_EXPECTED_FILES = 1000

    /**
     * 已知技术债登记（键 = 仓库相对路径 → 函数名 + 标量返回类型；2026-12-06 控制器裁决，
     * 全仓唯一一笔，不允许静默新增）。
     *
     * `oidcProtocolRegistration(): Boolean` 早于本分支（2026-01-24 引入），全部主源码无任何
     * 按名消费方；bean 值恒为常量 `true`（真实工作是往 ProtocolRegistry 注册 provider）。
     * 它与上面同一机制按类型隐式注入 **@Component 管理**的 Kotlin 类的每个带默认值 Boolean
     * 构造参数。2026-12-06 全上下文启动实测：`OAuth2Properties` 只有 @ConfigurationProperties
     * （无 @Component，走 binder 构造，不经构造器按类型装配），`forcePkceAuthCode` 运行值 =
     * `false`（代码默认值）——即该 bean 当前没有改变任何运行行为；@Component 侧的全部
     * Boolean 默认值要么同为 true、要么被 yml 绑定覆盖。撤除 / 改型属所有者决策，不在
     * 本任务范围。
     */
    private data class ScalarBeanDebt(val functionName: String, val returnType: String)

    private val knownScalarBeanDebt: Map<String, ScalarBeanDebt> = mapOf(
        "uiam-protocol/uiam-protocol-oidc/src/main/kotlin/net/uiam/protocol/oidc/config/OidcProtocolAutoConfiguration.kt" to
            ScalarBeanDebt(functionName = "oidcProtocolRegistration", returnType = "Boolean"),
    )

    private val repoRoot: File
        get() = generateSequence(File(System.getProperty("user.dir"))) { it.parentFile }
            .firstOrNull { File(it, "settings.gradle.kts").isFile }
            ?: error("找不到仓库根（settings.gradle.kts）")

    private fun mainSources(): List<Pair<File, String>> {
        val root = repoRoot
        return root.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .filter { !it.path.contains("${File.separator}build${File.separator}") }
            .map { it to it.relativeTo(root).path }
            .filter { (_, rel) -> !rel.startsWith(".worktrees") && "/src/main/kotlin/" in "/$rel" }
            .toList()
    }

    /** 单个文件扫出的标量 @Bean 位点：(行号 1-based, 函数名, 声明返回类型)。违规判定与登记自检共用同一检测序列。 */
    private data class ScalarBeanSite(val line: Int, val functionName: String, val returnType: String)

    private fun scalarBeanSites(file: File): List<ScalarBeanSite> {
        val rawLines = file.readLines()
        val code = KotlinSourceLines.strip(rawLines)
        val sites = mutableListOf<ScalarBeanSite>()
        code.forEachIndexed { idx, line ->
            if (!beanAnnotation.containsMatchIn(line)) return@forEachIndexed
            val funIdx = beanFunLine(code, idx) ?: return@forEachIndexed
            val name = funName.find(code[funIdx])?.groupValues?.get(1) ?: return@forEachIndexed
            val type = declaredReturnTypeOf(code, funIdx) ?: return@forEachIndexed
            val simpleName = type.removeSuffix("?").substringAfterLast('.')
            if (simpleName in scalarBeanTypes) sites += ScalarBeanSite(funIdx + 1, name, simpleName)
        }
        return sites
    }

    @Test
    fun `bean methods must not declare scalar return types`() {
        val sources = mainSources()
        assertTrue(
            sources.size >= MIN_EXPECTED_FILES,
            "守卫空转：只扫描到 ${sources.size} 个主源码文件（预期不少于 $MIN_EXPECTED_FILES），请检查 mainSources() 的路径过滤",
        )

        val violations = mutableListOf<String>()
        sources.forEach { (file, rel) ->
            val rawLines = file.readLines()
            scalarBeanSites(file).forEach { site ->
                // 登记只放行精确匹配的那一个位点（文件 + 函数名 + 返回类型三者全等）
                if (knownScalarBeanDebt[rel] == ScalarBeanDebt(site.functionName, site.returnType)) return@forEach
                violations += "$rel:${site.line}: ${rawLines[site.line - 1].trim()}"
            }
        }

        assertTrue(
            violations.isEmpty(),
            "主代码出现标量类型 @Bean（String/基本类型 bean 会按类型覆盖 Kotlin 构造器默认值参数，" +
                "如 MfaProperties.totpAlgorithm 曾被注入隧道节点 id；随机运行期值请在 @Bean 工厂方法内直接构造，" +
                "不要注册成 bean；确属技术债的按 knownScalarBeanDebt 的格式登记）：\n${violations.joinToString("\n")}",
        )
    }

    /**
     * 登记自检：knownScalarBeanDebt 里的每笔债必须仍能在对应文件找到同名同型的标量 @Bean。
     * bean 被移除 / 改名 / 改了返回类型即本测试红——登记只能随真实代码一起变，不允许空挂。
     */
    @Test
    fun `known debt registry must still match the code`() {
        val sourcesByKey = mainSources().associate { (file, rel) -> rel to file }
        val stale = knownScalarBeanDebt.mapNotNull { (rel, debt) ->
            val file = sourcesByKey[rel]
                ?: return@mapNotNull "$rel → 标量 @Bean ${debt.functionName}: ${debt.returnType}（文件不存在）"
            val sites = scalarBeanSites(file)
            val debtSite = debt.functionName to debt.returnType
            if (sites.map { it.functionName to it.returnType }.contains(debtSite)) null
            else "$rel → 标量 @Bean ${debt.functionName}: ${debt.returnType}（现扫描到标量 @Bean：${sites.joinToString { it.functionName + ": " + it.returnType }}）"
        }

        assertTrue(
            stale.isEmpty(),
            "knownScalarBeanDebt 里存在已失效的登记（对应代码已改动）。" +
                "若该标量 @Bean 被有意移除：**先**按 2026-12-06 裁决在 application.yml 固定 " +
                "uiam.oauth2.force-pkce-auth-code（2026-12-06 实测其运行值为 false——bean 值并未到达 " +
                "binder 构造的 OAuth2Properties，固定 yml 是裁决要求的保险步骤，防未来构造路径变化），" +
                "**然后**删除本登记：\n${stale.joinToString("\n")}",
        )
    }

    /** [beanAnnotation] 行之后（或同行）的第一个 `fun` 声明行；遇到下一个 @Bean 即止。 */
    private fun beanFunLine(code: List<String>, annotationIdx: Int): Int? {
        for (i in annotationIdx..minOf(annotationIdx + MAX_ANNOTATION_GAP, code.lastIndex)) {
            if (i > annotationIdx && beanAnnotation.containsMatchIn(code[i])) return null
            if (Regex("""\bfun\s+""").containsMatchIn(code[i])) return i
        }
        return null
    }

    /**
     * fun 声明的显式返回类型：从声明行起累积签名（多行参数表），参数括号按深度配对闭合后
     * 取 `: Type`；括号闭合处没有显式返回类型即推断类型，返回 null（不在守卫范围）。
     */
    private fun declaredReturnTypeOf(code: List<String>, funIdx: Int): String? {
        var signature = StringBuilder()
        val upper = minOf(funIdx + MAX_SIGNATURE_LINES, code.size)
        for (i in funIdx until upper) {
            signature.append(' ').append(code[i])
            val openParen = signature.indexOf('(')
            if (openParen < 0) continue
            var depth = 0
            var closeParen = -1
            for (j in openParen until signature.length) {
                when (signature[j]) {
                    '(' -> depth++
                    ')' -> {
                        depth--
                        if (depth == 0) {
                            closeParen = j
                            break
                        }
                    }
                }
            }
            if (closeParen < 0) continue
            // matchAt 要求正则覆盖整个 region（`: Type = expr` 覆盖不了）恒 null；find + ^ 锚定在子串开头
            return declaredReturnType.find(signature.substring(closeParen + 1))?.groupValues?.get(1)
        }
        return null
    }
}
