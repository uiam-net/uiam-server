package net.uiam.protocol.header.controller

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

/**
 * Header 协议 userinfo 端点（app-protocol-adapter task-7）
 *
 * 供 oauth2-proxy 等反向代理直连：以 SAS 签发的 Bearer access token 换取标准 claims
 * （sub/preferred_username/email/name）。端点自校验 Bearer token：
 * 缺失/无效 → 401（直接 ResponseEntity.status，不走 throwError 业务异常体系）；
 * JwtDecoder bean 不可用（OIDC 模块关闭等）→ 503，不影响启动（ObjectProvider 懒解析）。
 *
 * 注：请求自带无效 Bearer 时，资源服务器的 BearerTokenAuthenticationFilter 可能先于
 * 本端点返回 401——状态码契约一致，仅响应体形态不同。
 *
 * ⚠️ 注册与开关（review fix）：本类由组件扫描注册（与 oidc 模块的 controller 同一模式），
 * 类上的 @ConditionalOnProperty 使扫描路径同样受 uiam.protocol.header.enabled 门控——
 * enabled=false 时扫描跳过本类、端点真关停。AutoConfiguration 刻意不 @Bean 本类：
 * Spring 7 的 RequestMappingHandlerMapping.isHandler 只认 @Controller（不再接受仅
 * @RequestMapping 的 @Bean），去掉 @RestController 会静默丢路由；保留它 + 双注册则
 * 依赖 allow-bean-definition-overriding 掩盖冲突。二者取一：扫描即唯一注册路径。
 */
@ConditionalOnProperty(
    prefix = "uiam.protocol.header",
    name = ["enabled"],
    havingValue = "true",
    matchIfMissing = true
)
@RequestMapping("/v1")
@RestController
class HeaderUserinfoController(
    /**
     * 懒解析 SAS 的 jwtDecoder bean（AuthorizationServerConfig#jwtDecoder）。
     * OIDC 自动配置未启用时 bean 不存在，端点运行时 503 而非启动失败。
     */
    @Qualifier("jwtDecoder") private val jwtDecoderProvider: ObjectProvider<JwtDecoder>
) {

    private val logger = LoggerFactory.getLogger(HeaderUserinfoController::class.java)

    /**
     * Bearer access token → 标准 OIDC claims
     *
     * 缺失的 claim 省略键（不输出 null 值）。
     */
    @GetMapping("/header/userinfo")
    fun userinfo(
        @RequestHeader(value = "Authorization", required = false) authorization: String?
    ): ResponseEntity<Map<String, Any>> {
        val decoder = jwtDecoderProvider.getIfAvailable()
            ?: return jsonStatus(HttpStatus.SERVICE_UNAVAILABLE, "jwt_decoder_unavailable")

        val token = extractBearerToken(authorization)
            ?: return unauthorized("missing bearer token")

        val jwt = try {
            decoder.decode(token)
        } catch (e: JwtException) {
            logger.warn("Header userinfo rejected invalid bearer token: {}", e.message)
            return unauthorized("invalid bearer token")
        } catch (e: Exception) {
            logger.warn("Header userinfo failed to decode bearer token: {}", e.message)
            return unauthorized("invalid bearer token")
        }

        return ResponseEntity.ok(standardClaims(jwt))
    }

    private fun extractBearerToken(authorization: String?): String? =
        authorization
            ?.takeIf { it.startsWith(BEARER_PREFIX, ignoreCase = true) }
            ?.substring(BEARER_PREFIX.length)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }

    /**
     * 标准 claim 名映射；缺省 claim 省略键而非输出 null
     */
    private fun standardClaims(jwt: Jwt): Map<String, Any> {
        val claims = linkedMapOf<String, Any>()
        for (name in RESPONSE_CLAIMS) {
            val value = jwt.getClaimAsString(name)
            if (value != null) {
                claims[name] = value
            }
        }
        return claims
    }

    private fun unauthorized(message: String): ResponseEntity<Map<String, Any>> {
        val headers = HttpHeaders()
        headers.add(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\", error_description=\"$message\"")
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
            .headers(headers)
            .body(mapOf("error" to "invalid_token", "error_description" to message))
    }

    private fun jsonStatus(status: HttpStatus, error: String): ResponseEntity<Map<String, Any>> =
        ResponseEntity.status(status).body(mapOf("error" to error))

    private companion object {
        const val BEARER_PREFIX = "Bearer "
        val RESPONSE_CLAIMS = listOf("sub", "preferred_username", "email", "name")
    }
}
