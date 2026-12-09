package net.uiam.protocol.oidc.authentication

import org.slf4j.LoggerFactory
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import net.uiam.protocol.oidc.config.ResourceIndicators
import org.springframework.security.web.authentication.AuthenticationConverter
import org.springframework.util.StringUtils
import jakarta.servlet.http.HttpServletRequest

/**
 * OAuth2 密码授权模式请求转换器
 *
 * 将 /oidc/token 的 grant_type=password 请求转换为 OAuth2PasswordAuthenticationToken
 *
 *
 * @author UIAM Team
 */
class OAuth2PasswordAuthenticationConverter : AuthenticationConverter {

    private val logger = LoggerFactory.getLogger(OAuth2PasswordAuthenticationConverter::class.java)

    override fun convert(request: HttpServletRequest): Authentication? {
        logger.debug("OAuth2PasswordAuthenticationConverter.convert() called")

        val grantType = request.getParameter(OAuth2ParameterNames.GRANT_TYPE)
        logger.debug("grant_type: {}", grantType)

        if (grantType != "password") {
            logger.debug("grant_type is not 'password', returning null")
            return null
        }

        logger.debug("Processing password grant request")

        val username = request.getParameter("username")
        if (!StringUtils.hasText(username)) {
            throw OAuth2AuthenticationException(
                OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, "username parameter is required for password grant", null)
            )
        }

        val password = request.getParameter("password")
        if (!StringUtils.hasText(password)) {
            throw OAuth2AuthenticationException(
                OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, "password parameter is required for password grant", null)
            )
        }

        // 提取租户代码（优先级：Header > 参数）
        var tenantCode = request.getHeader("X-Tenant-Code")
        if (tenantCode.isNullOrEmpty()) {
            tenantCode = request.getHeader("X-Tenant-Id")
        }
        if (tenantCode.isNullOrEmpty()) {
            tenantCode = request.getParameter("tenant_code")
        }
        logger.debug("Extracted tenant_code: {}", tenantCode)

        // 提取 scope
        val scope = request.getParameter(OAuth2ParameterNames.SCOPE)
        val scopes = if (StringUtils.hasText(scope)) {
            scope!!.split(" ").toSet()
        } else {
            emptySet()
        }

        val additionalParameters = mutableMapOf<String, Any>()
        val clientId = request.getParameter(OAuth2ParameterNames.CLIENT_ID)
        val clientSecret = request.getParameter(OAuth2ParameterNames.CLIENT_SECRET)
        if (StringUtils.hasText(clientId)) {
            additionalParameters[OAuth2ParameterNames.CLIENT_ID] = clientId!!
        }
        if (clientSecret != null) {
            additionalParameters[OAuth2ParameterNames.CLIENT_SECRET] = clientSecret
        }

        // 提取客户端 IP（X-Forwarded-For 优先），供防爆破的 IP 维度计数
        val clientIp = resolveClientIp(request)
        if (clientIp != null) {
            additionalParameters["client_ip"] = clientIp
        }

        // S091×008：RFC 8707 resource indicators——多值透传（provider 规范化后写入授权记录）
        request.getParameterValues(ResourceIndicators.REQUEST_PARAM)?.takeIf { it.isNotEmpty() }?.let {
            additionalParameters[ResourceIndicators.REQUEST_PARAM] = it.toList()
        }

        val clientPrincipal = SecurityContextHolder.getContext().authentication
            ?: UsernamePasswordAuthenticationToken.unauthenticated(clientId.orEmpty(), clientSecret.orEmpty())

        return OAuth2PasswordAuthenticationToken(
            clientPrincipal,
            username!!,
            password!!,
            tenantCode,
            scopes,
            additionalParameters
        )
    }

    /** X-Forwarded-For 首个地址 > X-Real-IP > remoteAddr；均不可得返回 null。 */
    private fun resolveClientIp(request: HttpServletRequest): String? {
        request.getHeader("X-Forwarded-For")
            ?.split(",")
            ?.firstOrNull()
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?.let { return it }
        request.getHeader("X-Real-IP")?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        return request.remoteAddr?.takeIf { it.isNotEmpty() }
    }
}
