package net.uiam.protocol.oidc.filter

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.web.filter.OncePerRequestFilter
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.service.security.TenantStatusGuard
import net.uiam.core.service.security.TenantSuspendedException
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/**
 * 无状态 `/oidc/authorize` 入口校验与门户 SPA 转发网关（Zero SSR & Zero Cookies）。
 *
 * 在 SAS `OAuth2AuthorizationCodeRequestValidatingFilter` / `OAuth2AuthorizationEndpointFilter`
 * 之前拦截 `GET` 及 `application/x-www-form-urlencoded` `POST /oidc/authorize`：
 * 1. Phase 1（未建立可信 `redirect_uri`）：`client_id` 缺失/未知/停用、应用所属租户停用、
 *    `redirect_uri` 缺失或未注册 → 直接返回 400/403 `problem+json`（绝不重定向）；
 * 2. Phase 2（已校验 `client_id` 与 `redirect_uri`）：不支持的 `response_type`、应用缺少
 *    `authorization_code` grant、空/未授权 `scope`、PKCE 缺失或非 `S256`、冲突 `prompt`
 *    （`none` 与其他值组合）→ 按 RFC 6749 §4.1.2.1 `302` 回 `${redirect_uri}?error=...&state=...`；
 * 3. Phase 3（全校验通过）：`302` 跳转到 `${uiam.portal.base-url}/authorize?<preserved params>`，
 *    携带 `Cache-Control: no-store` 与 `Pragma: no-cache`，零 `Set-Cookie`、零 `HttpSession`。
 */
class OidcAuthorizeGatewayFilter(
    private val registeredClientRepository: RegisteredClientRepository,
    private val tenantStatusGuard: TenantStatusGuard,
    private val portalBaseUrl: String,
    authorizationEndpointUri: String = "/oidc/authorize",
    private val exceptionResolvers: ObjectProvider<HandlerExceptionResolver>? = null,
) : OncePerRequestFilter() {

    private val log = LoggerFactory.getLogger(OidcAuthorizeGatewayFilter::class.java)
    private val pathMatcher = PathPatternRequestMatcher.withDefaults().matcher(authorizationEndpointUri)

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        if (!matchesAuthorizeRequest(request)) {
            filterChain.doFilter(request, response)
            return
        }

        // -------- Phase 1: 未校验 redirect_uri 前严禁重定向 --------
        val clientIdParam = readSingleParam(request, "client_id")
        if (clientIdParam is ParamValue.Duplicate || clientIdParam !is ParamValue.Single || clientIdParam.value.isBlank()) {
            OidcFilterProblemSupport.writeProblem(
                exceptionResolvers, request, response,
                ErrorCodeEnum.INVALID_PARAMETER, "client_id 缺失或格式非法",
            )
            return
        }
        val clientId = clientIdParam.value.trim()
        val registeredClient = registeredClientRepository.findByClientId(clientId)
        if (registeredClient == null) {
            OidcFilterProblemSupport.writeProblem(
                exceptionResolvers, request, response,
                ErrorCodeEnum.INVALID_PARAMETER, "无效或已停用的 client_id",
            )
            return
        }

        val clientTenantId = clientTenantIdOf(registeredClient)
        if (clientTenantId != null) {
            try {
                tenantStatusGuard.requireActive(clientTenantId)
            } catch (_: TenantSuspendedException) {
                OidcFilterProblemSupport.writeProblem(
                    exceptionResolvers, request, response,
                    ErrorCodeEnum.TENANT_DISABLED, "应用所属租户已停用或过期",
                )
                return
            }
        }

        val redirectUriParam = readSingleParam(request, "redirect_uri")
        if (redirectUriParam is ParamValue.Duplicate || redirectUriParam !is ParamValue.Single || redirectUriParam.value.isBlank()) {
            OidcFilterProblemSupport.writeProblem(
                exceptionResolvers, request, response,
                ErrorCodeEnum.INVALID_PARAMETER, "redirect_uri 缺失或格式非法",
            )
            return
        }
        val redirectUri = redirectUriParam.value
        if (!registeredClient.redirectUris.contains(redirectUri)) {
            OidcFilterProblemSupport.writeProblem(
                exceptionResolvers, request, response,
                ErrorCodeEnum.INVALID_PARAMETER, "redirect_uri 未注册",
            )
            return
        }

        // -------- Phase 2: redirect_uri 已可信，参数错误按 RFC 6749 §4.1.2.1 302 回传 --------
        val stateParam = readSingleParam(request, "state")
        val state = (stateParam as? ParamValue.Single)?.value?.takeIf { it.isNotBlank() }

        val duplicateSingleKey = SINGLE_VALUE_PHASE2_PARAMS.firstOrNull { key ->
            readSingleParam(request, key) is ParamValue.Duplicate
        }
        if (duplicateSingleKey != null) {
            sendErrorRedirect(response, redirectUri, "invalid_request", "参数 $duplicateSingleKey 不得重复", state)
            return
        }

        val responseType = (readSingleParam(request, "response_type") as? ParamValue.Single)?.value?.trim()
        if (responseType.isNullOrEmpty()) {
            sendErrorRedirect(response, redirectUri, "invalid_request", "缺少 response_type 参数", state)
            return
        }
        if (responseType != RESPONSE_TYPE_CODE ||
            !registeredClient.authorizationGrantTypes.contains(AuthorizationGrantType.AUTHORIZATION_CODE)
        ) {
            sendErrorRedirect(
                response, redirectUri,
                "unsupported_response_type",
                "仅支持 authorization_code 授权模式 (response_type=code)",
                state,
            )
            return
        }

        val rawScope = (readSingleParam(request, "scope") as? ParamValue.Single)?.value
        val requestedScopes = rawScope?.split(' ')?.filter { it.isNotBlank() }?.toSet().orEmpty()
        if (requestedScopes.isEmpty() || !registeredClient.scopes.containsAll(requestedScopes)) {
            sendErrorRedirect(response, redirectUri, "invalid_scope", "请求的 scope 为空或包含未授权范围", state)
            return
        }

        val codeChallenge = (readSingleParam(request, "code_challenge") as? ParamValue.Single)?.value?.trim()
        val codeChallengeMethod = (readSingleParam(request, "code_challenge_method") as? ParamValue.Single)?.value?.trim()
        if (registeredClient.clientSettings.isRequireProofKey) {
            if (codeChallenge.isNullOrEmpty() || codeChallengeMethod != PKCE_METHOD_S256) {
                sendErrorRedirect(
                    response, redirectUri,
                    "invalid_request",
                    "客户端要求提供 S256 PKCE code_challenge 与 code_challenge_method",
                    state,
                )
                return
            }
        } else if (!codeChallengeMethod.isNullOrEmpty() && codeChallengeMethod != PKCE_METHOD_S256) {
            sendErrorRedirect(response, redirectUri, "invalid_request", "仅支持 S256 PKCE 校验方法", state)
            return
        }

        val rawPrompt = (readSingleParam(request, "prompt") as? ParamValue.Single)?.value
        if (!rawPrompt.isNullOrBlank()) {
            val promptTokens = rawPrompt.trim().split(Regex("\\s+")).filter { it.isNotBlank() }
            if (PROMPT_NONE in promptTokens && promptTokens.size > 1) {
                sendErrorRedirect(
                    response, redirectUri,
                    "invalid_request",
                    "prompt=none 不得与其他 prompt 值同时使用",
                    state,
                )
                return
            }
        }

        // -------- Phase 3: 无状态 302 跳转至 Portal SPA /authorize --------
        val forwardedParams = buildList {
            for (paramName in FORWARDED_PARAMS) {
                if (paramName == "resource") {
                    request.getParameterValues("resource")
                        ?.filter { it.isNotBlank() }
                        ?.forEach { add("resource" to it) }
                } else {
                    (readSingleParam(request, paramName) as? ParamValue.Single)
                        ?.value
                        ?.takeIf { it.isNotBlank() }
                        ?.let { add(paramName to it) }
                }
            }
        }
        val portalTarget = appendQueryParams("${portalBaseUrl.trimEnd('/')}/authorize", forwardedParams)
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store")
        response.setHeader(HttpHeaders.PRAGMA, "no-cache")
        log.debug("Stateless authorize gateway redirecting clientId={} to portal", clientId)
        response.sendRedirect(portalTarget)
    }

    private fun matchesAuthorizeRequest(request: HttpServletRequest): Boolean {
        if (!pathMatcher.matches(request)) return false
        if (HttpMethod.GET.matches(request.method)) return true
        if (HttpMethod.POST.matches(request.method)) {
            val contentType = request.contentType ?: return false
            return runCatching {
                MediaType.parseMediaType(contentType).isCompatibleWith(MediaType.APPLICATION_FORM_URLENCODED)
            }.getOrDefault(false)
        }
        return false
    }

    private fun sendErrorRedirect(
        response: HttpServletResponse,
        redirectUri: String,
        error: String,
        errorDescription: String,
        state: String?,
    ) {
        val params = buildList {
            add("error" to error)
            add("error_description" to errorDescription)
            if (!state.isNullOrBlank()) {
                add("state" to state)
            }
        }
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store")
        response.setHeader(HttpHeaders.PRAGMA, "no-cache")
        response.sendRedirect(appendQueryParams(redirectUri, params))
    }

    private fun clientTenantIdOf(registeredClient: RegisteredClient): Long? =
        registeredClient.clientSettings.getSetting<Any>(SETTING_TENANT_ID)
            ?.let { raw ->
                when (raw) {
                    is Number -> raw.toLong()
                    else -> raw.toString().toLongOrNull()
                }
            }

    private fun readSingleParam(request: HttpServletRequest, name: String): ParamValue {
        val values = request.getParameterValues(name) ?: return ParamValue.Missing
        return when {
            values.isEmpty() -> ParamValue.Missing
            values.size > 1 -> ParamValue.Duplicate
            else -> ParamValue.Single(values[0])
        }
    }

    private fun appendQueryParams(baseUri: String, params: List<Pair<String, String>>): String {
        if (params.isEmpty()) return baseUri
        val separator = if ('?' in baseUri) "&" else "?"
        val query = params.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, StandardCharsets.UTF_8)}=${URLEncoder.encode(v, StandardCharsets.UTF_8)}"
        }
        return "$baseUri$separator$query"
    }

    private sealed interface ParamValue {
        data object Missing : ParamValue
        data object Duplicate : ParamValue
        data class Single(val value: String) : ParamValue
    }

    companion object {
        private const val SETTING_TENANT_ID = "uiam.tenant_id"
        private const val RESPONSE_TYPE_CODE = "code"
        private const val PKCE_METHOD_S256 = "S256"
        private const val PROMPT_NONE = "none"

        private val SINGLE_VALUE_PHASE2_PARAMS = listOf(
            "response_type",
            "scope",
            "state",
            "code_challenge",
            "code_challenge_method",
            "nonce",
            "tenant_code",
            "prompt",
            "login_hint",
        )

        private val FORWARDED_PARAMS = listOf(
            "response_type",
            "client_id",
            "redirect_uri",
            "scope",
            "state",
            "code_challenge",
            "code_challenge_method",
            "nonce",
            "resource",
            "tenant_code",
            "prompt",
            "login_hint",
        )
    }
}
