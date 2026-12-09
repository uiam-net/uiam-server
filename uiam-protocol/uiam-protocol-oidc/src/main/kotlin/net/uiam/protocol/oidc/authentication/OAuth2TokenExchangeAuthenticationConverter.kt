package net.uiam.protocol.oidc.authentication

import jakarta.servlet.http.HttpServletRequest
import org.slf4j.LoggerFactory
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.web.authentication.AuthenticationConverter
import org.springframework.util.StringUtils
import net.uiam.protocol.oidc.config.ResourceIndicators

/**
 * OAuth2 Token Exchange 授权模式请求转换器 (RFC 8693)
 *
 * 将 /oidc/token 的 grant_type=urn:ietf:params:oauth:grant-type:token-exchange 请求
 * 转换为 [OAuth2TokenExchangeAuthenticationToken]。
 *
 * 解析的 RFC 8693 参数：
 * - subject_token / subject_token_type（必填）
 * - actor_token / actor_token_type（可选）
 * - requested_token_type（可选）
 * - scope（空格分隔）
 * - audience（空格分隔）
 * - resource（RFC 8707 resource indicators，空格分隔、同名参数可重复）
 *
 * 租户代码解析与 password converter 保持一致（Header > 参数）。
 *
 * @author UIAM Team
 */
class OAuth2TokenExchangeAuthenticationConverter : AuthenticationConverter {

    private val logger = LoggerFactory.getLogger(OAuth2TokenExchangeAuthenticationConverter::class.java)

    override fun convert(request: HttpServletRequest): Authentication? {
        logger.debug("OAuth2TokenExchangeAuthenticationConverter.convert() called")

        val grantType = request.getParameter(OAuth2ParameterNames.GRANT_TYPE)
        logger.debug("grant_type: {}", grantType)

        if (grantType != OAuth2TokenExchangeAuthenticationToken.TOKEN_EXCHANGE_GRANT_TYPE.value) {
            logger.debug("grant_type is not token-exchange, returning null")
            return null
        }

        logger.debug("Processing token-exchange grant request")

        // subject_token / subject_token_type 必填
        val subjectToken = request.getParameter("subject_token")
        if (!StringUtils.hasText(subjectToken)) {
            throw OAuth2AuthenticationException(
                OAuth2Error(
                    OAuth2ErrorCodes.INVALID_REQUEST,
                    "subject_token parameter is required for token-exchange grant",
                    null
                )
            )
        }

        val subjectTokenType = request.getParameter("subject_token_type")
        if (!StringUtils.hasText(subjectTokenType)) {
            throw OAuth2AuthenticationException(
                OAuth2Error(
                    OAuth2ErrorCodes.INVALID_REQUEST,
                    "subject_token_type parameter is required for token-exchange grant",
                    null
                )
            )
        }

        // 可选参数
        val actorToken = request.getParameter("actor_token")
        val actorTokenType = request.getParameter("actor_token_type")
        val requestedTokenType = request.getParameter("requested_token_type")

        // scope（空格分隔 → Set）
        val scope = request.getParameter(OAuth2ParameterNames.SCOPE)
        val scopes: Set<String>? = if (StringUtils.hasText(scope)) {
            scope!!.split(" ").filter { it.isNotBlank() }.toSet()
        } else {
            null
        }

        // audience（空格分隔 → Set）
        val audienceParam = request.getParameter("audience")
        val audience: Set<String>? = if (StringUtils.hasText(audienceParam)) {
            audienceParam!!.split(" ").filter { it.isNotBlank() }.toSet()
        } else {
            null
        }

        // RFC 8707 resource indicators（空格分隔 → Set；同名参数可重复）
        val resources: Set<String>? = request.getParameterValues(ResourceIndicators.REQUEST_PARAM)
            ?.flatMap { it.split(" ") }
            ?.filter { it.isNotBlank() }
            ?.toSet()
            ?.takeIf { it.isNotEmpty() }

        // 租户代码（优先级：Header > 参数，与 password converter 一致）
        var tenantCode = request.getHeader("X-Tenant-Code")
        if (tenantCode.isNullOrEmpty()) {
            tenantCode = request.getHeader("X-Tenant-Id")
        }
        if (tenantCode.isNullOrEmpty()) {
            tenantCode = request.getParameter("tenant_code")
        }
        logger.debug("Extracted tenant_code: {}", tenantCode)

        // 收集 client_id / client_secret 到 additionalParameters（与 password converter 一致）
        val additionalParameters = mutableMapOf<String, Any>()
        val clientId = request.getParameter(OAuth2ParameterNames.CLIENT_ID)
        val clientSecret = request.getParameter(OAuth2ParameterNames.CLIENT_SECRET)
        if (StringUtils.hasText(clientId)) {
            additionalParameters[OAuth2ParameterNames.CLIENT_ID] = clientId!!
        }
        if (clientSecret != null) {
            additionalParameters[OAuth2ParameterNames.CLIENT_SECRET] = clientSecret
        }

        // B9：提取受控扩展参数（仅白名单键名；实际是否生效由 Provider 按客户端策略裁决）
        val requestedExtraClaims = mutableMapOf<String, String>()
        for (paramName in TokenExchangeClaimPolicy.SUPPORTED_EXTRA_PARAM_NAMES) {
            val rawValue = request.getParameter(paramName)
            if (StringUtils.hasText(rawValue)) {
                val trimmed = rawValue!!.trim()
                if (trimmed.length > TokenExchangeClaimPolicy.MAX_EXTRA_PARAM_LENGTH) {
                    throw OAuth2AuthenticationException(
                        OAuth2Error(
                            OAuth2ErrorCodes.INVALID_REQUEST,
                            "$paramName parameter exceeds maximum length (${TokenExchangeClaimPolicy.MAX_EXTRA_PARAM_LENGTH})",
                            null
                        )
                    )
                }
                requestedExtraClaims[paramName] = trimmed
            }
        }

        // Batch 2A：Broker 托管型数字员工目标 UUID（可选；由 Provider 校验 agent_broker_policy）
        val targetAgentUuid = request.getParameter("target_agent_uuid")
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
        if (targetAgentUuid != null && targetAgentUuid.length > 64) {
            throw OAuth2AuthenticationException(
                OAuth2Error(
                    OAuth2ErrorCodes.INVALID_REQUEST,
                    "target_agent_uuid parameter exceeds maximum length (64)",
                    null
                )
            )
        }

        val clientPrincipal = SecurityContextHolder.getContext().authentication
            ?: UsernamePasswordAuthenticationToken.unauthenticated(clientId.orEmpty(), clientSecret.orEmpty())

        return OAuth2TokenExchangeAuthenticationToken(
            clientPrincipal,
            subjectToken!!,
            subjectTokenType!!,
            actorToken,
            actorTokenType,
            requestedTokenType,
            audience,
            scopes,
            tenantCode,
            additionalParameters,
            requestedExtraClaims,
            targetAgentUuid,
            resources
        )
    }
}
