package net.uiam.server.e2e.support

import tools.jackson.databind.ObjectMapper
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpHeaders
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.Base64

/**
 * E2E 场景 HTTP 客户端包装（基于 JDK HttpClient）。
 *
 * 固定 [HttpClient.Redirect.NEVER]，重定向由调用方显式控制，
 * 以便精确断言 302 Location 与无状态零 Cookie 契约（Zero SSR & Zero Cookies）。
 */
class E2eHttpClient(
    private val baseUrl: String,
    private val mapper: ObjectMapper,
) {

    data class Resp(
        val status: Int,
        val headers: HttpHeaders,
        val body: String?,
    ) {
        val location: String?
            get() = headers.firstValue("Location").orElse(null)

        val setCookies: List<String>
            get() = headers.allValues("Set-Cookie")

        fun assertNoSetCookie(scene: String = ""): Resp = apply {
            if (setCookies.isNotEmpty()) {
                val prefix = if (scene.isBlank()) "" else "$scene: "
                throw AssertionError("${prefix}响应不得包含 Set-Cookie 头，实际=$setCookies")
            }
        }

        fun cookie(name: String): String? {
            val prefix = "$name="
            return setCookies
                .firstOrNull { it.startsWith(prefix) }
                ?.substringAfter(prefix)
                ?.substringBefore(";")
        }
    }

    private val client: HttpClient = HttpClient.newBuilder()
        .followRedirects(HttpClient.Redirect.NEVER)
        .connectTimeout(REQUEST_TIMEOUT)
        .build()

    fun get(
        path: String,
        bearer: String? = null,
        headers: Map<String, String> = emptyMap(),
    ): Resp {
        val builder = newRequest(path, bearer = bearer, headers = headers)
            .GET()
        return send(builder.build())
    }

    fun postJson(
        path: String,
        body: Any?,
        bearer: String? = null,
        headers: Map<String, String> = emptyMap(),
    ): Resp {
        val payload = if (body == null) "" else mapper.writeValueAsString(body)
        val builder = newRequest(path, bearer = bearer, headers = headers)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
        return send(builder.build())
    }

    fun putJson(
        path: String,
        body: Any?,
        bearer: String? = null,
        headers: Map<String, String> = emptyMap(),
    ): Resp {
        val payload = if (body == null) "" else mapper.writeValueAsString(body)
        val builder = newRequest(path, bearer = bearer, headers = headers)
            .header("Content-Type", "application/json")
            .PUT(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
        return send(builder.build())
    }

    fun delete(
        path: String,
        bearer: String? = null,
        headers: Map<String, String> = emptyMap(),
    ): Resp {
        val builder = newRequest(path, bearer = bearer, headers = headers)
            .DELETE()
        return send(builder.build())
    }

    fun patchJson(
        path: String,
        body: Any,
        bearer: String,
        headers: Map<String, String> = emptyMap(),
    ): Resp {
        val builder = newRequest(path, bearer = bearer, headers = headers)
            .header("Content-Type", "application/json")
            .method("PATCH", HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)))
        return send(builder.build())
    }

    fun postForm(
        path: String,
        form: Map<String, List<String>>,
        basic: Pair<String, String>? = null,
        headers: Map<String, String> = emptyMap(),
    ): Resp {
        val encoded = form.entries.flatMap { (key, values) ->
            val encodedKey = URLEncoder.encode(key, StandardCharsets.UTF_8)
            values.map { value -> "$encodedKey=${URLEncoder.encode(value, StandardCharsets.UTF_8)}" }
        }.joinToString("&")
        return postFormRaw(path, encoded, basic = basic, headers = headers)
    }

    fun postFormRaw(
        path: String,
        encodedForm: String,
        basic: Pair<String, String>? = null,
        headers: Map<String, String> = emptyMap(),
    ): Resp {
        val builder = newRequest(path, basic = basic, headers = headers)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(encodedForm, StandardCharsets.UTF_8))
        return send(builder.build())
    }

    private fun newRequest(
        path: String,
        bearer: String? = null,
        basic: Pair<String, String>? = null,
        headers: Map<String, String> = emptyMap(),
    ): HttpRequest.Builder {
        val builder = HttpRequest.newBuilder()
            .uri(resolveUri(path))
            .timeout(REQUEST_TIMEOUT)
        if (bearer != null) {
            builder.header("Authorization", "Bearer $bearer")
        }
        if (basic != null) {
            val raw = "${basic.first}:${basic.second}"
            val encoded = Base64.getEncoder().encodeToString(raw.toByteArray(StandardCharsets.UTF_8))
            builder.header("Authorization", "Basic $encoded")
        }
        headers.forEach { (name, value) -> builder.header(name, value) }
        return builder
    }

    private fun resolveUri(path: String): URI {
        if (path.startsWith("http://") || path.startsWith("https://")) {
            return URI.create(path)
        }
        val normalizedBase = baseUrl.trimEnd('/')
        val normalizedPath = if (path.startsWith("/")) path else "/$path"
        return URI.create("$normalizedBase$normalizedPath")
    }

    private fun send(request: HttpRequest): Resp {
        val response = client.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        return Resp(
            status = response.statusCode(),
            headers = response.headers(),
            body = response.body(),
        ).assertNoSetCookie("${request.method()} ${request.uri().path}")
    }

    companion object {
        private val REQUEST_TIMEOUT: Duration = Duration.ofSeconds(30)
    }
}
