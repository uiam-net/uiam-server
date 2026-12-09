package net.uiam.protocol.oidc.config

import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization

/**
 * RFC 8707 resource indicators（S091×008）
 *
 * MCP 三方结构（客户端 → MCP server resource → 受保护资源）要求 access token 的
 * `aud` 指向资源标识而非 client_id。SAS 7.1.1 无原生支持：authorize 存档的
 * [OAuth2AuthorizationRequest]（含 additionalParameters）是 authorization_code 通道的
 * 事实来源；password 通道由 provider 从 token 请求透传后写 [ATTR_RESOURCE]。
 * `JwtTokenCustomizerConfig` 据此覆盖 SAS 默认的 aud=client_id——无 resource 参数时
 * 完全不动（存量客户端零破坏）。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
object ResourceIndicators {

    /** OAuth2 标准参数名（authorize + token 请求同名） */
    const val REQUEST_PARAM = "resource"

    /** 授权记录顶层属性（装饰器在 authorize 存档时 hoist，provider 在 password 通道直写） */
    const val ATTR_RESOURCE = "uiam.resource_indicators"

    /**
     * 规范化（RFC 8707 §7）：绝对 URI（有 scheme + 非空 ssp——`urn:` 等 hostless scheme
     * 同样合法）、无 fragment；http/https 做 scheme/host 小写 + 默认端口剥离，其余 scheme
     * 保留原值；去重保序。非法值丢弃——fail-open 到 client_id 默认受众，不阻断签发
     * （aud 是资源端自证的受众标签，解析失败不构成安全问题）。
     */
    fun parse(rawValues: Collection<String>): List<String> {
        val seen = LinkedHashSet<String>()
        rawValues.forEach { raw ->
            val uri = runCatching { java.net.URI(raw.trim()) }.getOrNull() ?: return@forEach
            val scheme = uri.scheme?.lowercase()
            val ssp = uri.schemeSpecificPart
            if (scheme.isNullOrEmpty() || ssp.isBlank() || uri.fragment != null) {
                return@forEach
            }
            val host = uri.host?.lowercase()
            seen.add(when {
                scheme == "https" || scheme == "http" -> {
                    if (host == null) return@forEach
                    val effectivePort = when {
                        (scheme == "https" && uri.port == 443) || (scheme == "http" && uri.port == 80) -> -1
                        else -> uri.port
                    }
                    if (effectivePort == -1) "$scheme://$host${uri.path ?: ""}"
                    else "$scheme://$host:$effectivePort${uri.path ?: ""}"
                }
                else -> "$scheme:$ssp"
            })
        }
        return seen.toList()
    }

    /**
     * 从授权记录解析 resource 指示符：顶层 [ATTR_RESOURCE]（装饰器/provider 写入，
     * refresh 复制后仍保留）优先，回退 authorize 存档的 OAuth2AuthorizationRequest
     * additionalParameters（未 hoist 的旧记录兜底）。无痕迹 → 空表（SAS 默认 aud=client_id）。
     */
    fun fromAuthorization(authorization: OAuth2Authorization?): List<String> {
        if (authorization == null) return emptyList()

        val hoisted = authorization.getAttribute<List<String>>(ATTR_RESOURCE)
        if (!hoisted.isNullOrEmpty()) {
            return hoisted
        }

        val request = authorization.getAttribute<OAuth2AuthorizationRequest>(
            OAuth2AuthorizationRequest::class.java.name
        ) ?: return emptyList()
        val raw = request.additionalParameters[REQUEST_PARAM] ?: return emptyList()
        val rawValues = when (raw) {
            is Collection<*> -> raw.map { it.toString() }
            else -> listOf(raw.toString())
        }
        return parse(rawValues)
    }
}
