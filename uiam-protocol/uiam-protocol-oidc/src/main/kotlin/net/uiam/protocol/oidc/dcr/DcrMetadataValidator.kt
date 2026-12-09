package net.uiam.protocol.oidc.dcr

import org.springframework.http.HttpStatus
import org.springframework.stereotype.Component
import java.net.URI

/** 校验通过的规范化 metadata（响应回显与落库映射的唯一事实源） */
data class DcrValidatedMetadata(
    val clientName: String?,
    val redirectUris: List<String>,
    val tokenEndpointAuthMethod: String,
    val grantTypes: List<String>,
    val scopes: List<String>,
    val isPublicClient: Boolean,
    val applicationType: String
)

/**
 * RFC 7591 client metadata 校验器（纯函数，S091）
 *
 * 白名单口径：
 * - auth method：none / client_secret_basic / client_secret_post（默认 basic）；
 *   private_key_jwt 等不在 DCR 通道开放（025/026 走管理端 JWK 登记链路）
 * - grant：authorization_code / refresh_token 子集，且必须含 authorization_code
 *   （v1 DCR 面向交互式 MCP/CLI 客户端；client_credentials 走管理端 M2M 应用）
 * - redirect_uris：https 任意主机；http 仅 loopback（localhost/127.0.0.1/[::1]，
 *   端口/路径不限——Codex 回调是 http://localhost:<随机端口>/callback/<id>，codex#30460；
 *   RFC 8252 的端口宽松匹配不需要——DCR 注册与授权请求用同一 URI 精确往返）
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
@Component
class DcrMetadataValidator {

    fun validate(request: DcrRegistrationReq, allowedScopes: Set<String>): DcrValidatedMetadata {
        val authMethod = request.tokenEndpointAuthMethod ?: DEFAULT_AUTH_METHOD
        if (authMethod !in SUPPORTED_AUTH_METHODS) {
            fail("invalid_client_metadata", "token_endpoint_auth_method 仅支持 $SUPPORTED_AUTH_METHODS: $authMethod")
        }
        val isPublicClient = authMethod == "none"

        val grantTypes = request.grantTypes.takeIf { it.isNotEmpty() } ?: DEFAULT_GRANT_TYPES
        if (grantTypes.any { it !in SUPPORTED_GRANT_TYPES }) {
            fail("invalid_client_metadata", "grant_types 仅支持 $SUPPORTED_GRANT_TYPES")
        }
        if ("authorization_code" !in grantTypes) {
            fail("invalid_client_metadata", "grant_types 必须包含 authorization_code")
        }

        val requestedScopes = request.scope?.trim()?.split(WHITESPACE)?.filter { it.isNotBlank() }
        val scopes = requestedScopes.takeIf { !it.isNullOrEmpty() } ?: allowedScopes.toList()
        scopes.firstOrNull { it !in allowedScopes }?.let {
            fail("invalid_client_metadata", "scope 未授权: $it")
        }

        val clientName = request.clientName
        if (clientName != null && clientName.length > MAX_CLIENT_NAME_LENGTH) {
            fail("invalid_client_metadata", "client_name 最长 $MAX_CLIENT_NAME_LENGTH 字符")
        }

        if (isPublicClient && request.redirectUris.isEmpty()) {
            fail("invalid_client_metadata", "公共客户端（none 认证）必须提供 redirect_uris")
        }
        request.redirectUris.forEach { ensureAcceptableRedirect(it) }

        return DcrValidatedMetadata(
            clientName = clientName,
            redirectUris = request.redirectUris,
            tokenEndpointAuthMethod = authMethod,
            grantTypes = grantTypes,
            scopes = scopes,
            isPublicClient = isPublicClient,
            applicationType = request.applicationType ?: "web"
        )
    }

    /** https 任意主机；http 仅回环主机（端口/路径不限）；其余拒绝为 invalid_redirect_uri */
    private fun ensureAcceptableRedirect(rawUri: String) {
        val uri = runCatching { URI(rawUri) }.getOrNull()
        if (uri == null || uri.scheme == null || uri.host == null && uri.schemeSpecificPart == null) {
            fail("invalid_redirect_uri", "redirect_uri 非法: $rawUri")
        }
        val scheme = uri.scheme.lowercase()
        val host = uri.host?.lowercase()
        val acceptable = when {
            scheme == "https" -> true
            scheme == "http" -> host in LOOPBACK_HOSTS
            else -> false
        }
        if (!acceptable) {
            fail("invalid_redirect_uri", "redirect_uri 仅允许 https 或 http 回环（localhost/127.0.0.1/[::1]）: $rawUri")
        }
    }

    private fun fail(error: String, description: String): Nothing =
        throw DcrMetadataException(error, description, HttpStatus.BAD_REQUEST)

    companion object {
        const val DEFAULT_AUTH_METHOD = "client_secret_basic"
        val SUPPORTED_AUTH_METHODS = setOf("none", "client_secret_basic", "client_secret_post")
        val DEFAULT_GRANT_TYPES = listOf("authorization_code", "refresh_token")
        val SUPPORTED_GRANT_TYPES = setOf("authorization_code", "refresh_token")
        val LOOPBACK_HOSTS = setOf("localhost", "127.0.0.1", "::1", "[::1]")
        const val MAX_CLIENT_NAME_LENGTH = 200
        private val WHITESPACE = Regex("\\s+")
    }
}
