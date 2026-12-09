package net.uiam.authn.filter

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.core.context.RequestContext
import net.uiam.core.context.UserContext
import net.uiam.core.exception.TenantMismatchException
import net.uiam.core.exception.UiamException
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.user.ISpaceService
import net.uiam.core.web.MvcExceptionDelegate
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse

/**
 * 统一上下文过滤器
 *
 * 从多种来源解析 Space + Tenant + User 上下文并设置到 RequestContext。
 *
 * 解析顺序：
 * 1. Space（X-Space-Id / subdomain / space_id param）→ 查到 space 后隐式获得 tenantId
 * 2. Tenant 兜底（X-Tenant-Id / JWT claims）→ 仅在无 space 上下文时使用
 * 3. User（JWT claims）
 *
 * 设计原则：
 * - Space → Tenant 是隐式关系（space 表有 tenant_id），有 space 就不需要单独传 tenant
 * - Subdomain 解析的是 space（不是 tenant）
 * - Tenant admin 可跨 space 操作，space 由前端通过 X-Space-Id Header 动态指定
 *
 * @author UIAM Team
 * @since 2026-03-24 v3.0 架构
 * @updated 2026-04-10 合并 RequestContextFilter，统一上下文解析
 */
@Component
open class SpaceContextFilter(
    private val subdomainTenantResolver: SubdomainTenantResolver,
    private val spaceService: ISpaceService,
    private val tenantService: ITenantService,
    /**
     * MVC 异常解析器（含 @RestControllerAdvice），租户不匹配时委托它出 problem+json 并落审计。
     * 用 ObjectProvider 延迟解析：过滤器是安全链基础设施，不在创建时就把 MVC 解析器
     * （及其背后的 advice / WebMvc 装配）拉进依赖图，让安全链装配与 MVC 装配互不牵制。
     */
    @param:Qualifier("handlerExceptionResolver")
    private val exceptionResolverProvider: ObjectProvider<HandlerExceptionResolver>
) : OncePerRequestFilter() {

    private val logger = LoggerFactory.getLogger(SpaceContextFilter::class.java)

    companion object {
        private const val HEADER_SPACE_ID = "X-Space-Id"
        private const val HEADER_TENANT_ID = "X-Tenant-Id"
        private const val PARAM_SPACE_ID = "space_id"
        private const val JWT_CLAIM_TENANT_ID = "tenant_id"
        private const val JWT_CLAIM_USER_ID = "user_id"
        private const val JWT_CLAIM_MEMBERSHIP_ID = "membership_id"
    }

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain
    ) {
        try {
            // ========== 1. 从 JWT 中提取用户信息 ==========
            // jwtTenantId 是 tenant 绑定的**唯一可信源**（S4 P0 安全修复）。
            // 后续所有 tenant/space 解析都必须与它一致，否则视为跨租户攻击。
            val jwtTenantId = extractFromJwt()

            // 系统租户（/sysv1/** 由 TenantResolverFilter 设置 system tenantCode）
            // 豁免绑定校验：可跨租户操作。
            val isSystemPath = RequestContext.isSystemTenant()

            // ========== 2. 解析 Space（优先）==========
            val resolvedSpace = resolveSpace(request)
            if (resolvedSpace != null) {
                val internalTenantId = resolvedSpace.internalTenantId
                val internalSpaceId = resolvedSpace.internalId
                if (internalTenantId == null || internalSpaceId == null) {
                    logger.warn(
                        "SpaceContextFilter: space 缺少内部ID, spaceUuid={}, tenantUuid={}",
                        resolvedSpace.id, resolvedSpace.tenantId
                    )
                    filterChain.doFilter(request, response)
                    return
                }

                // S4 绑定校验：space 所属 tenant 必须与 JWT tenant 一致（系统路径豁免）
                if (!isSystemPath) {
                    bindTenantOrFail(jwtTenantId, internalTenantId, "space ${resolvedSpace.id}")
                }

                // Space → 隐式获得 Tenant
                RequestContext.setTenantId(internalTenantId)
                RequestContext.setSpace(
                    spaceId = internalSpaceId,
                    spaceTier = resolvedSpace.tier,
                    spaceCode = resolvedSpace.code
                )
                // 如果 JWT 中没有 tenantCode，从 DB 补充
                if (RequestContext.getTenantCode().isBlank()) {
                    resolveTenantCodeFromDb(internalTenantId)
                }
                logger.debug(
                    "SpaceContextFilter: space={}, tenant={} (from space)",
                    resolvedSpace.id, resolvedSpace.tenantId
                )
            } else {
                // ========== 3. Tenant 兜底（无 space 上下文时，租户级操作）==========
                val tenantId = resolveTenantFallback(request, jwtTenantId, isSystemPath)
                if (tenantId != null) {
                    RequestContext.setTenantId(tenantId)
                    resolveTenantCodeFromDb(tenantId)
                    logger.debug("SpaceContextFilter: tenant={} (fallback, no space)", tenantId)
                }
            }

            // ========== 4. 设置 UserContext（向后兼容）==========
            val userContext = UserContext.get()
            userContext.tenantId = RequestContext.getTenantId()
            userContext.tenantCode = RequestContext.getTenantCode()
            UserContext.set(userContext)

            filterChain.doFilter(request, response)
        } catch (ex: UiamException) {
            // 本过滤器先于 DispatcherServlet，@RestControllerAdvice 看不到这里抛出的异常：
            // 原样上抛会逃逸到容器 /error（500 非 problem+json），且 UiamProblemBridgeAdvice
            // 的租户安全审计（TENANT_MISMATCH → SECURITY）无从触发。
            // 委托 MVC 异常解析器复用同一错误出口；解析器缺席或未接管时保持原样上抛——
            // 请求已被拒绝，无论如何都不继续过滤链。
            if (!MvcExceptionDelegate.resolve(exceptionResolverProvider, request, response, ex)) throw ex
        } finally {
            // S4 修复：UserContext 此前从不清理，存在跨请求 ThreadLocal 泄漏。
            // 与 RequestContext.clear() 配对，保证线程归还线程池时不残留。
            // 解析器已同步写完响应，此处清理不影响审计所需的上下文。
            RequestContext.clear()
            UserContext.clear()
        }
    }

    // ========== Space 解析 ==========

    /**
     * 多来源空间解析
     *
     * 优先级：X-Space-Id Header → subdomain → space_id param
     */
    private fun resolveSpace(request: HttpServletRequest): SpaceResp? {
        // 优先级 1: X-Space-Id Header
        val headerSpaceId = request.getHeader(HEADER_SPACE_ID)
        if (!headerSpaceId.isNullOrBlank()) {
            val space = getSpaceByIdentifier(headerSpaceId, "header_x_space_id")
            if (space != null) return space
            logger.warn("SpaceContextFilter: 无效的 X-Space-Id: {}", headerSpaceId)
        }

        // 优先级 2: 子域名解析 → spaceCode → 查询 space
        try {
            val resolution = subdomainTenantResolver.resolveSpaceFromHost(request.serverName)
            if (resolution != null && !resolution.spaceCode.isNullOrBlank()) {
                val tenant = tenantService.getTenantByCode(resolution.tenantCode)
                if (tenant != null) {
                    val tenantInternalId = tenant.internalId ?: return null
                    val space = spaceService.getByCode(tenantInternalId, resolution.spaceCode)
                    if (space != null) {
                        logger.debug(
                            "SpaceContextFilter: subdomain → tenantCode={}, spaceCode={}, spaceId={}",
                            resolution.tenantCode, resolution.spaceCode, space.id
                        )
                        return space
                    }
                }
            }
        } catch (e: Exception) {
            logger.error("SpaceContextFilter: 子域名空间解析异常", e)
        }

        // 优先级 3: ?space_id= 查询参数
        val paramSpaceId = request.getParameter(PARAM_SPACE_ID)
        if (!paramSpaceId.isNullOrBlank()) {
            val space = getSpaceByIdentifier(paramSpaceId, "query_param_space_id")
            if (space != null) return space
        }

        return null
    }

    private fun getSpaceByIdentifier(spaceId: String, source: String): SpaceResp? {
        return try {
            // 先尝试 UUID 查询（仅当值看起来像 UUID 时）
            if (looksLikeUuid(spaceId)) {
                val byUuid = spaceService.getByUuid(spaceId)
                if (byUuid != null) {
                    return byUuid
                }
            }

            // 回退到内部 ID
            val internalId = spaceId.toLongOrNull() ?: return null
            getSpaceById(internalId, source)
        } catch (e: Exception) {
            logger.error("SpaceContextFilter: [{}] 查询 space 异常: spaceId={}", source, spaceId, e)
            null
        }
    }

    private fun looksLikeUuid(value: String): Boolean {
        return value.contains("-") && value.length >= 32
    }

    private fun getSpaceById(spaceId: Long, source: String): SpaceResp? {
        return try {
            val space = spaceService.getById(spaceId)
            if (space == null) {
                logger.warn("SpaceContextFilter: [{}] space 不存在: spaceId={}", source, spaceId)
                return null
            }
            space
        } catch (e: Exception) {
            logger.error("SpaceContextFilter: [{}] 查询 space 异常: spaceId={}", source, spaceId, e)
            null
        }
    }

    // ========== Tenant 兜底解析 ==========

    /**
     * 无 space 上下文时的 tenant 解析（租户级操作）。
     *
     * S4 绑定逻辑：JWT tenant_id 是唯一可信源。
     * - 有 JWT tenant：若请求带 X-Tenant-Id header，必须与 JWT 一致，否则抛
     *   [TenantMismatchException]；header 缺失时直接用 JWT tenant
     * - 无 JWT tenant（匿名 / 预认证阶段，如登录）：回退到 header（这些路径
     *   由 SecurityConfig 的 permitAll 限定，且后续 SpaceContextFilter 在认证
     *   完成后会重新解析）
     * - 系统路径（isSystemPath=true）：豁免绑定，可跨租户
     *
     * @param jwtTenantId JWT 中的 tenant_id（可信源，可能为 null）
     * @param isSystemPath 当前是否在系统租户上下文（豁免绑定）
     */
    private fun resolveTenantFallback(
        request: HttpServletRequest,
        jwtTenantId: Long?,
        isSystemPath: Boolean
    ): Long? {
        // 系统路径豁免
        if (isSystemPath) {
            val headerTenantId = request.getHeader(HEADER_TENANT_ID)
            return headerTenantId?.toLongOrNull() ?: jwtTenantId
        }

        // 有 JWT tenant：以它为准，header 必须匹配
        if (jwtTenantId != null) {
            val headerTenantId = resolveDeclaredTenantId(request.getHeader(HEADER_TENANT_ID))
            if (headerTenantId != null && headerTenantId != jwtTenantId) {
                throw TenantMismatchException(jwtTenantId, headerTenantId)
            }
            return jwtTenantId
        }

        // 无 JWT tenant（匿名 / 预认证）：回退到 header，由后续认证流程接管
        val headerTenantId = request.getHeader(HEADER_TENANT_ID)
        return headerTenantId?.toLongOrNull()
    }

    /**
     * 已认证请求用 `X-Tenant-Id` 声明的租户内部 id。
     *
     * `X-Tenant-Id` 的官方形态是租户 uuid（`TenantResolverFilter` 同样按 uuid 解析）；此前这里只按
     * 数字解析，uuid 落 null 被静默忽略——用别租户的 uuid 声明租户既不报错也不生效（R8a）。
     * 现 uuid 同样解析后参与比对。非 uuid 的非数字串与解析不到的 uuid 仍返回 null（保持忽略语义，
     * 不在此处报参数错误）。仅用于已认证请求的比对：匿名 / 预认证请求的回退路径保持原样。
     */
    private fun resolveDeclaredTenantId(header: String?): Long? {
        val value = header?.trim().orEmpty()
        if (value.isEmpty()) return null
        value.toLongOrNull()?.let { return it }
        if (!looksLikeUuid(value)) return null
        return try {
            tenantService.getTenantByUuid(value)?.internalId
        } catch (e: Exception) {
            logger.warn("SpaceContextFilter: 解析 X-Tenant-Id 的 uuid 失败: {}", value, e)
            null
        }
    }

    /**
     * 绑定校验：声明的 tenant 必须与 JWT tenant 一致，否则抛 [TenantMismatchException]。
     *
     * 用于 [resolveSpace] 解析出的 space.tenantId 与 JWT tenant 的比对。
     * 系统路径不调用本方法（已在调用方豁免）。
     *
     * @param jwtTenantId JWT 中的 tenant_id（可信源）。为 null 时不校验（匿名请求）。
     * @param declaredTenantId 请求声明的 tenant（来自 header / space 解析）
     * @param source 用于日志标识来源（如 "space abc-123"）
     */
    private fun bindTenantOrFail(jwtTenantId: Long?, declaredTenantId: Long, source: String) {
        if (jwtTenantId == null) return // 匿名请求不校验
        if (declaredTenantId != jwtTenantId) {
            logger.warn(
                "SpaceContextFilter: tenant mismatch on {} - JWT tenant={}, declared tenant={}",
                source, jwtTenantId, declaredTenantId
            )
            throw TenantMismatchException(jwtTenantId, declaredTenantId)
        }
    }

    private fun resolveTenantCodeFromDb(tenantId: Long) {
        if (RequestContext.getTenantCode().isNotBlank()) return
        try {
            val tenant = tenantService.getTenantById(tenantId)
            if (tenant != null) {
                RequestContext.setTenantCode(tenant.code ?: "")
            }
        } catch (e: Exception) {
            logger.error("SpaceContextFilter: 查询 tenantCode 异常: tenantId={}", tenantId, e)
        }
    }

    // ========== JWT 提取 ==========

    /**
     * 从 JWT 中提取 userId、username、tenantId
     *
     * @return JWT 中的 tenantId（可能为 null）
     */
    private fun extractFromJwt(): Long? {
        val authentication = SecurityContextHolder.getContext().authentication ?: return null

        if (authentication is JwtAuthenticationToken) {
            val jwt = authentication.token

            // B9 纵深防御：外锚定执行令牌或携带非数字外部 tenant_id 的令牌，绝不允许落回
            // 「jwtTenantId == null → 回退信任 X-Tenant-Id header」分支，直接 403 拒绝。
            val externalFlag = jwt.claims["external_execution"]
            if (externalFlag == true || externalFlag?.toString()?.equals("true", ignoreCase = true) == true) {
                throw TenantMismatchException("external_execution", "uiam-self-api")
            }

            val userContext = UserContext.get()

            // userId → 同时设置 RequestContext 和 UserContext。
            // 人类 token 的 user_id 就是成员关系 id；机器 token（client_credentials）没有 user_id，
            // 主体由 membership_id（服务账号的成员关系）标识——同一口径，缺 user_id 时取它（R12c），
            // 否则机器 token 访问 /v1/user 端点时 UserContext.userId 为 null。
            val userId = jwt.claims[JWT_CLAIM_USER_ID] ?: jwt.claims[JWT_CLAIM_MEMBERSHIP_ID]
            if (userId != null) {
                val userIdLong = when (userId) {
                    is Long -> userId
                    is Int -> userId.toLong()
                    is String -> userId.toLongOrNull()
                    else -> null
                }
                if (userIdLong != null) {
                    RequestContext.setUserId(userIdLong)
                    userContext.userId = userIdLong
                }
            }

            // username
            val username = jwt.subject ?: ""
            RequestContext.setUsername(username)
            userContext.username = username

            // 确保 UserContext 已存入 ThreadLocal（get() 创建的新实例不会自动存储）
            UserContext.set(userContext)

            // tenantId（v3.0 中 JWT 可能不含，仅作兜底；若存在但不可解析为内部数字 ID，fail-closed）
            val tenantId = jwt.claims[JWT_CLAIM_TENANT_ID]
            return when (tenantId) {
                null -> null
                is Long -> tenantId
                is Int -> tenantId.toLong()
                is String -> {
                    val trimmed = tenantId.trim()
                    if (trimmed.isEmpty()) null
                    else trimmed.toLongOrNull()
                        ?: throw TenantMismatchException(trimmed, "non-numeric-jwt-tenant")
                }
                else -> throw TenantMismatchException(tenantId, "invalid-jwt-tenant")
            }
        } else if (authentication is UsernamePasswordAuthenticationToken
            && (authentication.details as? Map<*, *>)?.get("auth_method") == "PERSONAL_API_KEY"
        ) {
            val membershipId = authentication.principal?.toString()?.toLongOrNull()
            if (membershipId != null) {
                RequestContext.setUserId(membershipId)
                val userContext = UserContext.get()
                userContext.userId = membershipId
                UserContext.set(userContext)
            }
        }

        return null
    }
}
