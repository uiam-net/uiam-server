package net.uiam.authn.service.impl

import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authn.domain.entity.AppTemplateEntity
import net.uiam.authn.domain.enums.AppProtocol
import net.uiam.authn.domain.resp.TemplateCheck
import net.uiam.authn.domain.resp.TemplateVerifyResp
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

/**
 * 可注入的 HTTP 探测函数（app-protocol-adapter Task 8 Addendum 4）。
 *
 * 网络层只依赖此函数：生产用 [Companion.DEFAULT]（Java HttpClient，5s 超时），
 * 测试注入桩实现，不发真实网络请求。网络异常（超时/连接失败）向上抛，
 * 由 [TemplateVerifyService.verify] 统一捕获转为 check(ok=false)。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
fun interface TemplateHttpFetcher {

    /** GET [url]，返回响应（状态码 + body）；网络异常直接抛出。 */
    fun fetch(url: String): HttpResponse<String>

    companion object {

        private const val TIMEOUT_SECONDS = 5L

        /** 默认实现：共享 HttpClient，连接/请求各 5s 超时，跟随重定向（3xx 落到最终状态码）。 */
        val DEFAULT: TemplateHttpFetcher = run {
            val client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(TIMEOUT_SECONDS))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build()
            TemplateHttpFetcher { url ->
                val request = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(TIMEOUT_SECONDS))
                    .GET()
                    .build()
                client.send(request, HttpResponse.BodyHandlers.ofString())
            }
        }
    }
}

/**
 * 模板配置校验（试连）服务（app-protocol-adapter Task 8）
 *
 * 按模板协议做轻量连接探测，产出 [TemplateVerifyResp]（每项探测一条 [TemplateCheck]，
 * 整体 ok = 全部 checks ok，Task 10 向导按 checks 渲染）：
 * - OIDC：`GET {domain}/.well-known/openid-configuration`，200 + JSON 含
 *   `issuer/authorization_endpoint/token_endpoint`；
 * - HEADER：`GET {domain}` 200-399；LINK：default_paths.launchUrl 用 config 渲染
 *   （复用 [renderTemplateDefaultPaths]，与实例化同源）后探测 200-399；
 * - SAML/LDAP_SERVER：占位协议，check(ok=false)「后续版本提供」；
 * - URL 来源（Addendum 1）：OIDC/HEADER 取 `config["domain"]`（trim 尾斜杠、无 scheme 补
 *   `https://`，缺失/非法 → check 失败不抛）；LINK 无 domain 键，用渲染后的 launchUrl。
 * - 超时/连接失败/非期望状态码全部归 check(ok=false, message=摘要)，整体不抛（Addendum 4）。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
@Service
open class TemplateVerifyService(
    private val fetch: TemplateHttpFetcher = TemplateHttpFetcher.DEFAULT
) {

    private val log = LoggerFactory.getLogger(TemplateVerifyService::class.java)

    private val objectMapper = JsonMapper.builder().findAndAddModules().build()

    /** 校验模板配置：按协议探测，聚合为 TemplateVerifyResp（整体不抛）。 */
    fun verify(template: AppTemplateEntity, config: Map<String, String>): TemplateVerifyResp {
        val checks = when (AppProtocol.fromCode(template.protocol)) {
            AppProtocol.OIDC -> listOf(probeOidcDiscovery(config))
            AppProtocol.HEADER -> listOf(probeDomainReachability(config))
            AppProtocol.LINK -> listOf(probeLaunchUrl(template, config))
            AppProtocol.SAML -> listOf(pendingCheck(SAML_CHECK, "SAML 协议连接探测将在后续版本提供（P2）"))
            AppProtocol.LDAP_SERVER -> listOf(pendingCheck(LDAP_CHECK, "LDAP Server 连接探测将在后续版本提供（P3）"))
            null -> listOf(
                TemplateCheck(
                    name = CONNECTION_CHECK,
                    ok = false,
                    message = "不支持的模板协议: ${template.protocol}"
                )
            )
        }
        return TemplateVerifyResp(ok = checks.all { it.ok }, checks = checks)
    }

    // ================================ Per-protocol probes ================================

    /** OIDC：discovery 文档探测（200 + issuer/authorization_endpoint/token_endpoint）。 */
    private fun probeOidcDiscovery(config: Map<String, String>): TemplateCheck {
        val base = resolveDomain(config)
            ?: return TemplateCheck(DISCOVERY_CHECK, ok = false, message = DOMAIN_MISSING_MESSAGE)
        return probe("$base/.well-known/openid-configuration", DISCOVERY_CHECK) { resp ->
            if (resp.statusCode() != 200) {
                return@probe TemplateCheck(
                    name = DISCOVERY_CHECK,
                    ok = false,
                    message = "OIDC Discovery 返回 ${resp.statusCode()}（期望 200）"
                )
            }
            val missing = DISCOVERY_REQUIRED_FIELDS.filter { resp.body().parseJson()?.path(it).isAbsent() }
            if (missing.isNotEmpty()) {
                return@probe TemplateCheck(
                    name = DISCOVERY_CHECK,
                    ok = false,
                    message = "OIDC Discovery 响应缺少字段: ${missing.joinToString(", ")}"
                )
            }
            TemplateCheck(name = DISCOVERY_CHECK, ok = true, message = null)
        }
    }

    /** HEADER：domain 根地址可达性探测（200-399 即通过）。 */
    private fun probeDomainReachability(config: Map<String, String>): TemplateCheck {
        val base = resolveDomain(config)
            ?: return TemplateCheck(CONNECTION_CHECK, ok = false, message = DOMAIN_MISSING_MESSAGE)
        return probe(base, CONNECTION_CHECK) { resp ->
            probeStatusCheck(CONNECTION_CHECK, resp)
        }
    }

    /** LINK：default_paths.launchUrl 渲染后探测（无 domain 键，Addendum 1）。 */
    private fun probeLaunchUrl(template: AppTemplateEntity, config: Map<String, String>): TemplateCheck {
        val launchUrl = renderTemplateDefaultPaths(template.defaultPaths, config)?.launchUrl
            ?: return TemplateCheck(
                name = LAUNCH_URL_CHECK,
                ok = false,
                message = "launchUrl 未就绪（default_paths.launchUrl 缺失或占位符未渲染，请在配置中提供对应值）"
            )
        return probe(launchUrl, LAUNCH_URL_CHECK) { resp ->
            probeStatusCheck(LAUNCH_URL_CHECK, resp)
        }
    }

    // ================================ Helpers ================================

    /** 发起探测并兜底网络异常：超时/连接失败/非法 URL 一律转为 check(ok=false, message=摘要)。 */
    private fun probe(url: String, checkName: String, onResponse: (HttpResponse<String>) -> TemplateCheck): TemplateCheck =
        try {
            onResponse(fetch.fetch(url))
        } catch (e: Exception) {
            if (e is InterruptedException) Thread.currentThread().interrupt()
            log.info("模板探测失败: url={}, error={}", url, e.message)
            TemplateCheck(name = checkName, ok = false, message = "连接失败: ${e.summary()}")
        }

    /** LINK/HEADER 的状态码判定：200-399 通过。 */
    private fun probeStatusCheck(checkName: String, resp: HttpResponse<String>): TemplateCheck =
        if (resp.statusCode() in SUCCESS_RANGE) {
            TemplateCheck(name = checkName, ok = true, message = null)
        } else {
            TemplateCheck(
                name = checkName,
                ok = false,
                message = "返回状态码 ${resp.statusCode()}（期望 2xx/3xx）"
            )
        }

    /**
     * 解析探测 base URL（OIDC/HEADER ← `config["domain"]`，Addendum 1）：
     * 归一化实现收敛到同包 [normalizeTemplateDomain]（与实例化 redirectUri 派生单一来源）。
     */
    private fun resolveDomain(config: Map<String, String>): String? = normalizeTemplateDomain(config["domain"])

    private fun pendingCheck(name: String, message: String): TemplateCheck =
        TemplateCheck(name = name, ok = false, message = message)

    /** JSON 文本 → JsonNode；非合法 JSON 返回 null。 */
    private fun String.parseJson(): JsonNode? = try {
        objectMapper.readTree(this)
    } catch (e: Exception) {
        null
    }

    /** discovery 必需字段视为"缺失"：JSON 缺键（MissingNode）/ null / 空白文本。 */
    private fun JsonNode?.isAbsent(): Boolean =
        this == null || this.isMissingNode || this.isNull || (this.isTextual && this.asText().isBlank())

    /** 异常摘要：类型简单名 + message（message 可能为 null）。 */
    private fun Exception.summary(): String =
        listOfNotNull(this::class.simpleName, message?.takeIf { it.isNotBlank() }).joinToString(": ")

    private companion object {
        private const val DISCOVERY_CHECK = "discovery"
        private const val CONNECTION_CHECK = "connection"
        private const val LAUNCH_URL_CHECK = "launchUrl"
        private const val SAML_CHECK = "saml"
        private const val LDAP_CHECK = "ldap"

        private val DISCOVERY_REQUIRED_FIELDS = listOf("issuer", "authorization_endpoint", "token_endpoint")
        private const val DOMAIN_MISSING_MESSAGE =
            "domain 未配置或非法（需提供如 https://gitlab.example.com 的应用域名）"
        private val SUCCESS_RANGE = 200..399
    }
}
