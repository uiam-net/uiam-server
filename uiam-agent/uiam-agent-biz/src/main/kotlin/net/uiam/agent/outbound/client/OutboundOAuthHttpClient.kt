package net.uiam.agent.outbound.client

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.http.MediaType
import org.springframework.http.client.SimpleClientHttpRequestFactory
import org.springframework.stereotype.Component
import org.springframework.util.LinkedMultiValueMap
import org.springframework.web.client.RestClient
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.net.InetAddress
import java.net.URI
import java.time.Duration

data class OutboundOAuthTokenResponse(
    val accessToken: String,
    val refreshToken: String? = null,
    val tokenType: String = "Bearer",
    val expiresIn: Long? = null,
    val scope: String? = null
)

class OutboundOAuthHttpException(
    val httpStatus: Int,
    val oauthError: String?,
    override val message: String
) : RuntimeException(message)

interface OutboundOAuthHttpClient {
    fun exchangeToken(tokenUrl: String, formParams: Map<String, String>): OutboundOAuthTokenResponse
    fun revokeToken(revocationUrl: String, formParams: Map<String, String>)
}

@Component
open class DefaultOutboundOAuthHttpClient(
    @Value("\${uiam.agent.outbound.allow-insecure-http:false}")
    private val allowInsecureHttp: Boolean = false
) : OutboundOAuthHttpClient {

    private val logger = LoggerFactory.getLogger(DefaultOutboundOAuthHttpClient::class.java)

    private val restClient: RestClient = RestClient.builder()
        .requestFactory(SimpleClientHttpRequestFactory().apply {
            setConnectTimeout(Duration.ofSeconds(10))
            setReadTimeout(Duration.ofSeconds(10))
        })
        .build()

    override fun exchangeToken(tokenUrl: String, formParams: Map<String, String>): OutboundOAuthTokenResponse {
        validateUrlForSsrf(tokenUrl)
        val form = LinkedMultiValueMap<String, String>().apply {
            formParams.forEach { (k, v) -> add(k, v) }
        }
        val body = try {
            restClient.post()
                .uri(tokenUrl)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON)
                .body(form)
                .retrieve()
                .body(String::class.java)
        } catch (ex: org.springframework.web.client.RestClientResponseException) {
            val errJson = runCatching { JacksonUtils.parseMap(ex.responseBodyAsString) }.getOrNull()
            val oauthErr = errJson?.get("error")?.toString()
            throw OutboundOAuthHttpException(
                httpStatus = ex.statusCode.value(),
                oauthError = oauthErr,
                message = "OAuth token endpoint returned ${ex.statusCode.value()}: ${oauthErr ?: ex.message}"
            )
        }
        val map = body?.let { runCatching { JacksonUtils.parseMap(it) }.getOrNull() }
            ?: throw OutboundOAuthHttpException(502, "invalid_response", "Invalid JSON from token endpoint")
        val accessToken = map["access_token"]?.toString()?.takeIf { it.isNotBlank() }
            ?: throw OutboundOAuthHttpException(502, map["error"]?.toString(), "Missing access_token in response")
        return OutboundOAuthTokenResponse(
            accessToken = accessToken,
            refreshToken = map["refresh_token"]?.toString()?.takeIf { it.isNotBlank() },
            tokenType = map["token_type"]?.toString()?.takeIf { it.isNotBlank() } ?: "Bearer",
            expiresIn = (map["expires_in"] as? Number)?.toLong(),
            scope = map["scope"]?.toString()?.takeIf { it.isNotBlank() }
        )
    }

    override fun revokeToken(revocationUrl: String, formParams: Map<String, String>) {
        validateUrlForSsrf(revocationUrl)
        val form = LinkedMultiValueMap<String, String>().apply {
            formParams.forEach { (k, v) -> add(k, v) }
        }
        runCatching {
            restClient.post()
                .uri(revocationUrl)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .toBodilessEntity()
        }.onFailure {
            logger.warn("Outbound OAuth revocation call failed url={} err={}", revocationUrl, it.message)
        }
    }

    /**
     * SSRF 硬防护：仅允许 https://（dev 可配放行），拒绝回环、私网、链路本地与 localhost。
     */
    fun validateUrlForSsrf(rawUrl: String) {
        val uri = runCatching { URI.create(rawUrl.trim()) }.getOrElse {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法 URL: $rawUrl")
        }
        val scheme = uri.scheme?.lowercase()
        if (scheme != "https" && !(allowInsecureHttp && scheme == "http")) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "仅允许 https:// 出站 OAuth 端点: $rawUrl")
        }
        val host = uri.host?.lowercase()?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "URL 缺少 host: $rawUrl")
        if (host == "localhost" || host.endsWith(".localhost") || host.endsWith(".internal")) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "禁止访问本地/内网域名: $host")
        }
        val addresses = runCatching { InetAddress.getAllByName(host) }.getOrElse { emptyArray() }
        for (addr in addresses) {
            if (addr.isLoopbackAddress ||
                addr.isSiteLocalAddress ||
                addr.isLinkLocalAddress ||
                addr.isAnyLocalAddress ||
                addr.isMulticastAddress
            ) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "禁止访问回环/私网/链路本地 IP: $host (${addr.hostAddress})")
            }
        }
    }
}
