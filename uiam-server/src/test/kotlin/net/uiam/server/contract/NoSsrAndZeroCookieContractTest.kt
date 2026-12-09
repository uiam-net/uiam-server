package net.uiam.server.contract

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider
import org.springframework.core.type.filter.AnnotationTypeFilter
import org.springframework.http.MediaType
import org.springframework.stereotype.Controller
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PatchMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.ResponseBody
import org.springframework.web.bind.annotation.RestController
import java.io.File

/**
 * 零 SSR & 零 Cookie 架构守卫（stateless-spa-oidc Task 7）：
 *
 * 1. 类路径不得存在 Thymeleaf（`spring-boot-starter-thymeleaf` 已彻底移除）；
 * 2. 全仓不得存在返回 HTML（`text/html` / `TEXT_HTML_VALUE`）或 Thymeleaf 视图的 `@Controller` / `@RestController`；
 * 3. 已拆除的托管页/会话类（`HostedLogin*`, `HostedConsent*`, `OidcSessionSupportConfig`,
 *    `AuthorizationConsentController`）不得残留；
 * 4. 全仓主源码不得使用 `HttpSession` / `Set-Cookie` / `addCookie` / `request.cookies` /
 *    `HttpSessionSecurityContextRepository` / `HttpSessionEventPublisher` / `HttpSessionListener`；
 * 5. `SecurityConfig` 与 `AuthorizationServerConfig` 强制 `STATELESS`、`requestCache.disable()`、`csrf.disable()`。
 */
class NoSsrAndZeroCookieContractTest {

    private val basePackage = "net.uiam"
    private val minExpectedSrcRoots = 20

    private val repoRoot: File
        get() = generateSequence(File(System.getProperty("user.dir"))) { it.parentFile }
            .firstOrNull { File(it, "settings.gradle.kts").isFile }
            ?: error("找不到仓库根（settings.gradle.kts）")

    @Test
    fun `thymeleaf must not be on classpath or declared in gradle build files`() {
        val thymeleafPresent = listOf(
            "org.thymeleaf.TemplateEngine",
            "org.springframework.boot.autoconfigure.thymeleaf.ThymeleafAutoConfiguration",
            "org.springframework.boot.thymeleaf.autoconfigure.ThymeleafAutoConfiguration",
        ).filter { className -> runCatching { Class.forName(className) }.isSuccess }
        assertTrue(
            thymeleafPresent.isEmpty(),
            "Thymeleaf 不得出现在运行类路径中：$thymeleafPresent",
        )

        val gradleViolations = repoRoot.walkTopDown()
            .filter { it.isFile && it.name.endsWith(".gradle.kts") }
            .filter { !it.relativeTo(repoRoot).path.startsWith(".worktrees") }
            .filter { "spring-boot-starter-thymeleaf" in it.readText() }
            .map { it.relativeTo(repoRoot).path }
            .toList()
        assertTrue(
            gradleViolations.isEmpty(),
            "Gradle 构建文件仍引用 spring-boot-starter-thymeleaf：$gradleViolations",
        )
    }

    @Test
    fun `no controller or rest controller produces text_html or renders ssr views`() {
        val provider = ClassPathScanningCandidateComponentProvider(false)
        provider.addIncludeFilter(AnnotationTypeFilter(Controller::class.java))
        provider.addIncludeFilter(AnnotationTypeFilter(RestController::class.java))

        val candidates = provider.findCandidateComponents(basePackage)
            .mapNotNull { runCatching { Class.forName(it.beanClassName) }.getOrNull() }
        assertTrue(candidates.size >= 50, "守卫空转：只扫描到 ${candidates.size} 个控制器类")

        val htmlViolations = mutableListOf<String>()
        for (clazz in candidates) {
            val classHasRestBody = clazz.isAnnotationPresent(RestController::class.java) ||
                clazz.isAnnotationPresent(ResponseBody::class.java)

            clazz.getAnnotation(RequestMapping::class.java)?.produces?.forEach { prod ->
                if (prod.contains(MediaType.TEXT_HTML_VALUE, ignoreCase = true)) {
                    htmlViolations += "${clazz.name}: class @RequestMapping produces=$prod"
                }
            }

            for (method in clazz.declaredMethods) {
                val isHandlerMethod = method.isAnnotationPresent(RequestMapping::class.java) ||
                    method.isAnnotationPresent(GetMapping::class.java) ||
                    method.isAnnotationPresent(PostMapping::class.java) ||
                    method.isAnnotationPresent(PutMapping::class.java) ||
                    method.isAnnotationPresent(DeleteMapping::class.java) ||
                    method.isAnnotationPresent(PatchMapping::class.java)
                if (isHandlerMethod && !classHasRestBody && !method.isAnnotationPresent(ResponseBody::class.java)) {
                    htmlViolations += "${clazz.name}#${method.name}: @Controller 处理方法缺少 @ResponseBody（禁止 SSR 视图渲染）"
                }

                val producesValues = buildList {
                    method.getAnnotation(RequestMapping::class.java)?.produces?.let { addAll(it) }
                    method.getAnnotation(GetMapping::class.java)?.produces?.let { addAll(it) }
                    method.getAnnotation(PostMapping::class.java)?.produces?.let { addAll(it) }
                    method.getAnnotation(PutMapping::class.java)?.produces?.let { addAll(it) }
                    method.getAnnotation(DeleteMapping::class.java)?.produces?.let { addAll(it) }
                    method.getAnnotation(PatchMapping::class.java)?.produces?.let { addAll(it) }
                }
                producesValues.forEach { prod ->
                    if (prod.contains(MediaType.TEXT_HTML_VALUE, ignoreCase = true)) {
                        htmlViolations += "${clazz.name}#${method.name}: produces=$prod"
                    }
                }
            }
        }

        assertTrue(
            htmlViolations.isEmpty(),
            "发现禁止的 HTML/SSR 控制器端点：\n${htmlViolations.joinToString("\n")}",
        )
    }

    @Test
    fun `deleted hosted SSR classes and templates must not exist`() {
        val removedClasses = listOf(
            "net.uiam.protocol.oidc.controller.HostedLoginController",
            "net.uiam.protocol.oidc.controller.HostedConsentController",
            "net.uiam.protocol.oidc.controller.HostedLoginOptionsController",
            "net.uiam.protocol.oidc.config.HostedLoginEntryPoint",
            "net.uiam.protocol.oidc.config.OidcSessionSupportConfig",
            "net.uiam.authn.controller.AuthorizationConsentController",
        )
        val lingering = removedClasses.filter { runCatching { Class.forName(it) }.isSuccess }
        assertTrue(lingering.isEmpty(), "已拆除的 SSR 类仍存在于类路径：$lingering")
    }

    @Test
    fun `main kotlin sources must not use HttpSession cookies or TEXT_HTML`() {
        val mainRoots = repoRoot.walkTopDown()
            .filter { it.isDirectory && it.name == "main" && it.parentFile?.name == "src" }
            .filter { !it.relativeTo(repoRoot).path.startsWith(".worktrees") }
            .toList()
        assertTrue(mainRoots.size >= minExpectedSrcRoots, "守卫空转：仅扫描到 ${mainRoots.size} 个 src/main 目录")

        val bannedPatterns = listOf(
            "TEXT_HTML" to Regex("""\bTEXT_HTML(_VALUE)?\b"""),
            "text/html literal" to Regex(""""text/html\b"""),
            "HttpSession API" to Regex("""\b(HttpSessionSecurityContextRepository|HttpSessionEventPublisher|HttpSessionListener|CookieCsrfTokenRepository)\b"""),
            "Servlet getSession" to Regex("""\.getSession\s*\("""),
            "Cookie API" to Regex("""(\.addCookie\s*\(|\.cookies\b|"Set-Cookie"|HttpHeaders\.SET_COOKIE)"""),
            "Stateful session policy" to Regex("""SessionCreationPolicy\.(IF_REQUIRED|ALWAYS)"""),
        )

        val violations = mutableListOf<String>()
        for (root in mainRoots) {
            root.walkTopDown()
                .filter { it.isFile && it.extension == "kt" }
                .forEach { file ->
                    val rel = file.relativeTo(repoRoot).path
                    val rawLines = file.readLines()
                    val codeLines = KotlinSourceLines.strip(rawLines)
                    codeLines.forEachIndexed { idx, code ->
                        bannedPatterns.forEach { (label, regex) ->
                            if (regex.containsMatchIn(code)) {
                                violations += "$rel:${idx + 1} [$label]: ${rawLines[idx].trim()}"
                            }
                        }
                    }
                }
        }

        assertTrue(
            violations.isEmpty(),
            "主源码违反 Zero SSR & Zero Cookies 硬约束：\n${violations.joinToString("\n")}",
        )
    }

    @Test
    fun `security chains enforce STATELESS requestCache disabled csrf disabled and AS matcher scoped to oidc and well-known`() {
        val authServerConfigFile = repoRoot.resolve(
            "uiam-protocol/uiam-protocol-oidc/src/main/kotlin/net/uiam/protocol/oidc/config/AuthorizationServerConfig.kt"
        )
        val securityConfigFile = repoRoot.resolve(
            "uiam-authn/uiam-authn-biz/src/main/kotlin/net/uiam/authn/config/SecurityConfig.kt"
        )

        val asCode = KotlinSourceLines.strip(authServerConfigFile.readLines()).joinToString("\n")
        assertTrue("SessionCreationPolicy.STATELESS" in asCode, "AuthorizationServerConfig 必须配置 STATELESS")
        assertTrue("cache.disable()" in asCode || ".disable()" in asCode, "AuthorizationServerConfig 必须禁用 requestCache 和 csrf")
        assertTrue("OidcAuthorizeGatewayFilter" in asCode, "AuthorizationServerConfig 必须注册 OidcAuthorizeGatewayFilter")
        assertFalse("\"/login\"" in asCode, "AuthorizationServerConfig 不得再 matcher /login")
        assertFalse("\"/consent\"" in asCode, "AuthorizationServerConfig 不得再 matcher /consent")
        assertFalse("\"/qr-confirm.html\"" in asCode, "AuthorizationServerConfig 不得再 matcher /qr-confirm.html")

        val secCode = KotlinSourceLines.strip(securityConfigFile.readLines()).joinToString("\n")
        assertTrue("SessionCreationPolicy.STATELESS" in secCode, "SecurityConfig 必须配置 STATELESS")
        assertTrue("cache.disable()" in secCode, "SecurityConfig 必须禁用 requestCache")
        assertTrue("csrf.disable()" in secCode, "SecurityConfig 必须禁用 csrf")
    }
}
