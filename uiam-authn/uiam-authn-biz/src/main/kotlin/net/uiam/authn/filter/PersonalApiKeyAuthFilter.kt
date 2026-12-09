package net.uiam.authn.filter

import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.http.HttpHeaders
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.authn.repository.CredentialRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.businessProblem
import net.uiam.core.web.MvcExceptionDelegate
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.OffsetDateTime

/**
 * Personal API Key 认证过滤器
 *
 * 依赖 BearerTokenRouterFilter 设置的 request attribute，
 * 当 token 类型为 API_KEY 时，查询数据库验证密钥并设置认证上下文。
 *
 * 密钥被拒不再手写响应体，而是交给 MVC 异常解析器（统一错误出口，见 [MvcExceptionDelegate]）：
 * 无效 / 缺失 → `credential_invalid`，已过期 → `api_key_expired`，已失效 → `api_key_revoked`；
 * 密钥库自身故障 → 500 `system_error`（不伪装成认证失败）。
 *
 * @author UIAM Team
 */
@Component
open class PersonalApiKeyAuthFilter(
    private val credentialStore: CredentialRepository,
    private val roleRepository: RoleRepository,
    private val subjectRoleRepository: SubjectRoleRepository,
    /** 统一错误出口的委托对象（MVC 解析器按 bean 名注入）；缺席时只写状态码 */
    @param:Qualifier("handlerExceptionResolver")
    private val exceptionResolvers: ObjectProvider<HandlerExceptionResolver>? = null,
) : OncePerRequestFilter() {

    private val logger = LoggerFactory.getLogger(PersonalApiKeyAuthFilter::class.java)

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain
    ) {
        val tokenType = request.getAttribute(BearerTokenRouterFilter.ATTR_TOKEN_TYPE) as? String
        if (tokenType != BearerTokenRouterFilter.TOKEN_TYPE_API_KEY) {
            filterChain.doFilter(request, response)
            return
        }

        val rawKey = request.getAttribute(BearerTokenRouterFilter.ATTR_RAW_TOKEN) as? String
        if (rawKey.isNullOrBlank()) {
            reject(request, response, ErrorCodeEnum.CREDENTIAL_INVALID, "缺少 API Key")
            return
        }

        try {
            // 查询所有活跃的 Personal API Key（不按 identifier 查询，防止时序攻击）
            val credentials = credentialStore.listActiveApiKeys()

            // 恒定时间比较，防止时序攻击
            val computedHash = sha256(rawKey)
            val credential = credentials.find { cred ->
                val id = cred.identifier
                id != null && MessageDigest.isEqual(
                    computedHash.toByteArray(StandardCharsets.UTF_8),
                    id.toByteArray(StandardCharsets.UTF_8)
                )
            } ?: run {
                reject(request, response, ErrorCodeEnum.CREDENTIAL_INVALID, "API Key 无效")
                return
            }

            if (!credential.isActive()) {
                reject(request, response, ErrorCodeEnum.API_KEY_REVOKED, "API Key 已失效")
                return
            }

            if (credential.isExpired()) {
                reject(request, response, ErrorCodeEnum.API_KEY_EXPIRED, "API Key 已过期")
                return
            }

            val membershipId = credential.membershipId ?: run {
                // 密钥没有挂到任何成员上：数据缺陷，对调用方与「密钥无效」同形
                logger.warn("API Key 未关联成员: credentialId={}", credential.id)
                reject(request, response, ErrorCodeEnum.CREDENTIAL_INVALID, "API Key 无效")
                return
            }

            // 根据 secret_metadata 中的 role_scope 决定角色加载方式
            val secretMetadataStr = credential.secretMetadata
            val authorities = if (secretMetadataStr.isNullOrBlank()) {
                // 无元数据，走标准全量加载
                loadAllRoles(membershipId)
            } else {
                val meta = parseMetadata(secretMetadataStr)
                val roleScope = meta["role_scope"]
                if (roleScope == "custom") {
                    val roleIds = meta["role_ids"]?.split(",")?.mapNotNull { it.trim().takeIf { value -> value.isNotBlank() } }
                    if (roleIds.isNullOrEmpty()) {
                        loadAllRoles(membershipId)
                    } else {
                        loadSpecificRoles(roleIds)
                    }
                } else {
                    // "full" 或未指定，加载全部角色
                    loadAllRoles(membershipId)
                }
            }

            val authentication = UsernamePasswordAuthenticationToken(
                membershipId.toString(),
                null,
                authorities
            ).apply { details = mapOf("auth_method" to "PERSONAL_API_KEY") }

            SecurityContextHolder.getContext().authentication = authentication

            // 与 JWT 路径（SpaceContextFilter 从 tenant_id claim）对齐：PAT 请求同样需要
            // 租户上下文（/v1/authz/decisions 等按 RequestContext.tenantId 解析）。密钥无
            // 归属租户（数据缺陷）时不捏造，维持 fail-closed。
            credential.tenantId?.let { RequestContext.setTenantId(it) }

            try {
                credential.lastUsedAt = OffsetDateTime.now()
                credential.updatedAt = OffsetDateTime.now()
                credentialStore.update(credential)
            } catch (e: Exception) {
                logger.warn("更新 API Key last_used_at 失败: {}", e.message)
            }

        } catch (e: Exception) {
            logger.error("API Key 认证异常", e)
            reject(request, response, ErrorCodeEnum.SYSTEM_ERROR, "API Key 认证失败，请稍后重试")
            return
        }

        filterChain.doFilter(request, response)
    }

    private fun sha256(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(input.toByteArray(Charsets.UTF_8))
        return hash.joinToString("") { "%02x".format(it) }
    }

    /**
     * 加载 membership 的全部角色
     */
    private fun loadAllRoles(membershipId: Long): List<SimpleGrantedAuthority> {
        val roles = subjectRoleRepository.selectAllEffectiveRoles(membershipId)
        return roles.mapNotNull { role ->
            role.code?.let { SimpleGrantedAuthority("ROLE_$it") }
        }.ifEmpty { listOf(SimpleGrantedAuthority("ROLE_USER")) }
    }

    /**
     * 加载指定角色 ID 对应的权限
     */
    private fun loadSpecificRoles(roleIds: List<String>): List<SimpleGrantedAuthority> {
        if (roleIds.isEmpty()) return listOf(SimpleGrantedAuthority("ROLE_USER"))
        val roles = roleRepository.findByUuids(roleIds)
        return roles.mapNotNull { role ->
            role.code?.let { SimpleGrantedAuthority("ROLE_$it") }
        }.ifEmpty { listOf(SimpleGrantedAuthority("ROLE_USER")) }
    }

    /**
     * 解析 secret_metadata JSON
     */
    private fun parseMetadata(json: String): Map<String, String> {
        if (json.isBlank()) return emptyMap()
        return try {
            val objectMapper = JsonMapper.builder().findAndAddModules().build()
            val node = objectMapper.readTree(json)
            val result = mutableMapOf<String, String>()
            node.properties().forEach { entry ->
                result[entry.key] = if (entry.value.isArray) {
                    entry.value.mapNotNull { child -> child.asText().takeIf { it.isNotBlank() } }.joinToString(",")
                } else {
                    entry.value.asText()
                }
            }
            result
        } catch (e: Exception) {
            logger.warn("解析 API Key metadata 失败: {}", e.message)
            emptyMap()
        }
    }

    /**
     * 密钥被拒：RFC 7235 质询头（只随 401 出）+ 统一错误出口（解析器缺席时只写状态码）。
     */
    private fun reject(
        request: HttpServletRequest,
        response: HttpServletResponse,
        errorCode: ErrorCodeEnum,
        message: String,
    ) {
        if (errorCode.httpStatus == 401) {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer")
        }
        val resolvers = exceptionResolvers
        if (resolvers != null &&
            MvcExceptionDelegate.resolve(resolvers, request, response, businessProblem(errorCode, message))
        ) {
            return
        }
        response.status = errorCode.httpStatus
    }
}
