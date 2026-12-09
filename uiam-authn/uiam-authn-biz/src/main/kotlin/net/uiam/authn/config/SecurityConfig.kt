package net.uiam.authn.config

import net.uiam.agent.security.McpAccessGuard
import net.uiam.authn.filter.BearerTokenRouterFilter
import net.uiam.authn.filter.JwtAuthenticationFilter
import net.uiam.authn.filter.PersonalApiKeyAuthFilter
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.filter.SpaceContextFilter
import net.uiam.authn.security.ProblemAccessDeniedHandler
import net.uiam.authn.security.ProblemAuthenticationEntryPoint
import net.uiam.authn.service.impl.ActiveTokenServiceImpl
import net.uiam.core.context.RequestContext
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Lazy
import org.springframework.context.annotation.Primary
import org.springframework.core.annotation.Order
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.security.web.SecurityFilterChain
import org.springframework.web.servlet.HandlerExceptionResolver

/**
 * Spring Security 安全配置
 *
 * 配置应用程序的安全策略：
 * - 认证和授权规则
 * - 登录和登出处理
 * - 密码编码器
 * - CORS 配置
 * - CSRF 保护
 * - JWT 认证过滤器（单设备登录）
 *
 * @author UIAM Team
 */
// proxyBeanMethods=false：Boot 4.1 下 CGLIB 增强的 Kotlin 配置类丢失主构造元数据，
// 无法完成构造器注入（No default constructor found）。@Bean 间依赖改用方法参数注入。
@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true, securedEnabled = true, jsr250Enabled = true)
open class SecurityConfig(
    private val csrfProperties: CsrfProperties,
    private val corsProperties: CorsProperties,
    private val subjectRoleRepository: net.uiam.authz.repository.SubjectRoleRepository,
    private val roleRepository: net.uiam.authz.repository.RoleRepository,
    private val spaceContextFilter: SpaceContextFilter,
    private val personalApiKeyAuthFilter: PersonalApiKeyAuthFilter,
    private val applicationStore: ApplicationRepository,
    private val tokenBlacklistService: net.uiam.authn.service.ITokenBlacklistService,
    private val tenantStatusGuard: net.uiam.core.service.security.TenantStatusGuard,
    // P5：/mcp 准入守卫（aud 资源指示符 + 机器主体 AIC 状态）
    private val mcpAccessGuard: McpAccessGuard,
    // 018：成员禁用/离职后存量 JWT 断流（Redis 缓存 60s）
    private val membershipStatusGuard: net.uiam.core.service.security.MembershipStatusGuard? = null,
    // 015：部署级公开路径扩展（只增不减；基线清单仍以代码为准）
    private val publicPathsProperties: PublicPathsProperties? = null,
    // RBAC2 DSD：JWT authorities 组装时的动态职责分离过滤（SSD 在分配通道拦截，不在此层）
    private val sodConstraintService: net.uiam.authz.engine.SodConstraintService? = null,
    private val dpopProofValidatorProvider: ObjectProvider<net.uiam.authn.security.DpopProofValidator>? = null,
    // 嵌入式单租户配置：Spring 注入真实 bean；缺省值（关闭态）供既有单测兼容
    private val embeddedProperties: net.uiam.core.config.EmbeddedModeProperties =
        net.uiam.core.config.EmbeddedModeProperties(),
) {

    @Autowired
    lateinit var connectorRateLimitFilter: jakarta.servlet.Filter

    private val logger = org.slf4j.LoggerFactory.getLogger(SecurityConfig::class.java)

    /**
     * JWT Authorities 转换器
     *
     * 从 JWT claims 中提取用户ID，然后从数据库（authz RBAC）查询角色
     * 这样角色变化会立即生效，无需重新登录
     *
     * 注意：直接使用 Mapper 查询，绕过 Service 层的缓存序列化问题
     */
    @Bean
    @Primary
    open fun jwtGrantedAuthoritiesConverter(): org.springframework.core.convert.converter.Converter<
            org.springframework.security.oauth2.jwt.Jwt,
            Collection<org.springframework.security.core.GrantedAuthority>
            > {
        logger.info("========================================")
        logger.info("✅ jwtGrantedAuthoritiesConverter Bean 被创建了！")
        logger.info("========================================")

        // 自定义 authorities 转换器：从数据库查询用户角色
        return org.springframework.core.convert.converter.Converter { jwt ->
            val authorities = mutableListOf<org.springframework.security.core.GrantedAuthority>()

            logger.debug("JwtAuthenticationConverter: claims={}", jwt.claims)

            // B9 隔离守卫（置于 try 之外，禁止被 ROLE_USER 兜底 catch 吞掉）：
            // 外锚定执行令牌（如 workflow-runner / chat-session / preset-sync，带 external_execution=true
            // 或非 UIAM 内置 principal_type）专供下游执行面（DSH / Tool Sandbox）使用，绝不允许访问 UIAM 自身 API。
            assertNotExternalExecutionToken(jwt)

            // 062（守卫在 try 之外，禁止被 ROLE_USER 兜底 catch 吞掉）：
            // 停用/过期/删除租户的存量 token 一律 401（Redis 缓存 60s → 断流 SLA ≤60s）
            val tokenTenantId = jwt.claims["tenant_id"]?.toString()?.toLongOrNull()
            if (tokenTenantId != null) {
                try {
                    tenantStatusGuard.requireActive(tokenTenantId)
                } catch (e: net.uiam.core.service.security.TenantSuspendedException) {
                    throw org.springframework.security.authentication.AuthenticationServiceException(
                        "Tenant is suspended or expired", e
                    )
                }
            }

            // 018（同样置于 try 之外）：成员禁用/离职后存量 JWT 断流。
            // membership_id 覆盖人类（user_id=membership_id）与机器（SA membership）两条路径；
            // Redis 缓存 60s → 禁用生效 SLA ≤60s（禁用动作还会删授权记录+拉黑 jti 双保险）
            val tokenMembershipId = jwt.claims["membership_id"]?.toString()?.toLongOrNull()
                ?: jwt.claims["user_id"]?.toString()?.toLongOrNull()
            if (tokenMembershipId != null) {
                try {
                    membershipStatusGuard?.requireActive(tokenMembershipId)
                } catch (e: net.uiam.core.service.security.MembershipSuspendedException) {
                    throw org.springframework.security.authentication.AuthenticationServiceException(
                        "Membership is suspended or removed", e
                    )
                }
            }

            try {
                // P1: 优先用 principal_type claim 区分人类/机器（新 token），
                // 回退到 user_id 是否存在的启发式（兼容 P1 之前颁发的 token）。
                val principalType = jwt.claims["principal_type"]?.toString()
                val isMachine = principalType == "machine" || principalType == "client" || principalType == "agent"

                if (isMachine) {
                    // P1 机器/Agent 路径：membership_id claim 已由 JwtTokenCustomizer 注入
                    val membershipId = jwt.claims["membership_id"]?.toString()?.toLongOrNull()
                        ?: jwt.claims["user_id"]?.toString()?.toLongOrNull()
                    if (membershipId != null) {
                        val roles = loadRolesTenantScoped(tokenTenantId, membershipId)
                        logger.debug("Machine/Agent token roles loaded: membershipId={}, count={}", membershipId, roles.size)
                        addRolesAndPermissionsToAuthorities(roles, authorities, tokenTenantId)
                    } else {
                        // membership_id 缺失：回退到 client_id → SA 解析（兼容未带 claim 的边缘情况）
                        val clientId = jwt.claims["client_id"]?.toString()?.takeIf { it.isNotBlank() } ?: jwt.subject
                        val fallbackMembershipId = clientId?.let { applicationStore.findServiceAccountMembershipIdByClientId(it) }
                        if (fallbackMembershipId != null) {
                            val roles = loadRolesTenantScoped(tokenTenantId, fallbackMembershipId)
                            addRolesAndPermissionsToAuthorities(roles, authorities, tokenTenantId)
                        } else {
                            logger.warn("Machine/Agent token missing membership_id and no service account found for subject={}", clientId)
                            authorities.add(org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_USER"))
                        }
                    }
                } else {
                    // 人类路径：user_id claim（= membership id）
                    val userId = jwt.claims["user_id"]?.toString()?.toLongOrNull()
                    if (userId != null) {
                        val roles = loadRolesTenantScoped(tokenTenantId, userId)
                        logger.debug("User roles loaded: userId={}, count={}", userId, roles.size)
                        addRolesAndPermissionsToAuthorities(roles, authorities, tokenTenantId)
                    } else {
                        // 兼容旧 M2M token（无 principal_type 也无 user_id）
                        val clientId = jwt.subject
                        val membershipId = clientId?.let { applicationStore.findServiceAccountMembershipIdByClientId(it) }
                        if (membershipId != null) {
                            logger.debug("Legacy M2M token resolved via clientId={}", clientId)
                            val roles = loadRolesTenantScoped(tokenTenantId, membershipId)
                            addRolesAndPermissionsToAuthorities(roles, authorities, tokenTenantId)
                        } else {
                            logger.warn("JWT has no user_id, no principal_type, and no resolvable service account; granting ROLE_USER")
                            authorities.add(org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_USER"))
                        }
                    }
                }
            } catch (e: Exception) {
                // P1 修复：原 catch 只 error + printStackTrace 但不兜底，导致 authorities 为空，
                // 请求会被后续授权检查拒绝（而非降级）。改为至少给 ROLE_USER，避免静默零权限。
                logger.error("Failed to load roles from JWT; granting ROLE_USER as fallback", e)
                authorities.add(org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_USER"))
            }

            // P3: delegated token 的权限裁剪。
            // 如果 token 有 act claim（delegated token），用 permissions claim 作为权限边界，
            // 过滤掉不在 permissions 集合内的 PERM_* authorities——让 P2 的权限交集真正生效。
            // 无 act claim 的 token（普通用户/机器）不受影响，保留全量 RBAC。
            val actClaim = jwt.claims["act"]
            val isEphemeralSubAgent = jwt.claims["delegation_mode"]?.toString() == "ephemeral_sub_agent"
            if (actClaim != null || isEphemeralSubAgent) {
                val delegatedPerms = extractPermissionsFromClaim(jwt.claims["permissions"])
                if (delegatedPerms.isNotEmpty() || isEphemeralSubAgent) {
                    // 只保留 ROLE_* 和在 permissions 内的 PERM_*
                    val retained = authorities.filterTo(mutableListOf()) { auth ->
                        val authName = auth.authority ?: ""
                        authName.startsWith("ROLE_") ||
                            authName.removePrefix("PERM_") in delegatedPerms
                    }
                    authorities.clear()
                    authorities.addAll(retained)
                    // 注入 permissions claim 本身为 PERM_*（它们可能不在 RBAC 里，
                    // 但委托方通过 token-exchange 或 sub-agent 派生显式授予了）
                    delegatedPerms.forEach { perm ->
                        authorities.add(org.springframework.security.core.authority.SimpleGrantedAuthority("PERM_$perm"))
                    }
                    logger.debug("Delegated/Sub-Agent token permissions applied: {} perms", delegatedPerms.size)
                }
            }

            logger.debug("Final authorities: {}", authorities.map { it.authority })
            authorities
        }
    }

    /**
     * B9 隔离守卫：拒绝外锚定执行令牌访问 UIAM 自身资源端点。
     */
    internal fun assertNotExternalExecutionToken(jwt: org.springframework.security.oauth2.jwt.Jwt) {
        if (isExternalExecutionToken(jwt)) {
            logger.warn(
                "Rejected external execution token on UIAM resource endpoint: principal_type={}, external_execution={}",
                jwt.claims["principal_type"], jwt.claims["external_execution"]
            )
            throw org.springframework.security.authentication.AuthenticationServiceException(
                "External execution token is not accepted by UIAM resource APIs"
            )
        }
    }

    /**
     * 从 JWT claim 提取 permissions 集合（P3）。
     *
     * 兼容两种 claim 形态：
     * - List/Collection：`["user.read", "user.write"]`
     * - String：空格或逗号分隔 `"user.read,user.write"`
     */
    @Suppress("UNCHECKED_CAST")
    private fun extractPermissionsFromClaim(raw: Any?): Set<String> {
        if (raw == null) return emptySet()
        return when (raw) {
            is Collection<*> -> raw.mapNotNull { it?.toString() }.toSet()
            is String -> raw.split(" ", ",").map { it.trim() }.filter { it.isNotEmpty() }.toSet()
            else -> emptySet()
        }
    }

    /**
     * 将角色列表及其关联权限添加到 authorities 集合
     *
     * RBAC2 DSD：入口处先做动态职责分离过滤——互斥角色对仅激活 level 较高者，
     * 落选角色不注入任何 ROLE_/PERM_ authorities（含其权限，避免越权面扩大）。
     * DSD 查询失败降级为不过滤（可用性优先），SSD 分配守卫不受影响。
     *
     * 注入两种 authorities：
     * - ROLE_{roleCode}：角色级权限（供 @PreAuthorize/hasRole 使用）
     * - PERM_{permissionCode}：权限级权限（供 @RequiresPermission 切面使用，零 DB 校验）
     *
     * 如果有角色则添加对应 authorities，否则添加默认 ROLE_USER
     */
    private fun addRolesAndPermissionsToAuthorities(
        roles: List<net.uiam.authz.domain.entity.RoleEntity>,
        authorities: MutableList<org.springframework.security.core.GrantedAuthority>,
        tokenTenantId: Long?
    ) {
        if (roles.isNotEmpty()) {
            val effectiveRoles = applyDsdActivationFilter(roles, tokenTenantId)
            if (effectiveRoles.isEmpty()) {
                logger.warn("⚠️  DSD 过滤后无剩余可激活角色，使用默认 ROLE_USER")
                authorities.add(org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_USER"))
                return
            }
            // RBAC1：沿父链展开祖先——持有角色继承祖先的 ROLE_/PERM_（DSD 裁剪在前，
            // 被裁角色的祖先一并不注入）
            val inheritedRoles = roleRepository.findRolesWithAncestors(effectiveRoles)
            val roleCodes = mutableListOf<String>()
            inheritedRoles.forEach { role ->
                role.code?.let { roleCode ->
                    roleCodes.add(roleCode)
                    authorities.add(org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_$roleCode"))
                }
            }

            // 查询这些角色（含继承祖先）关联的 permissions，注入 PERM_{code}
            // 权限校验切面（PermissionValidationAspect）会从 authorities 中匹配 PERM_ 前缀，
            // 实现 token-bound 的零 DB 鉴权（含 M2M Service Account 场景）。
            val roleIds = inheritedRoles.mapNotNull { it.id }
            if (roleIds.isNotEmpty()) {
                val permissions = roleRepository.findPermissionsByRoleIds(roleIds)
                permissions.forEach { permission ->
                    permission.code?.let { code ->
                        authorities.add(org.springframework.security.core.authority.SimpleGrantedAuthority("PERM_$code"))
                    }
                }
                logger.info("  ✅ 注入角色: {}，权限: {}",
                    roleCodes,
                    permissions.mapNotNull { it.code })
            }
        } else {
            logger.warn("⚠️  没有分配任何角色，使用默认 ROLE_USER")
            authorities.add(org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_USER"))
        }
    }

    /**
     * DSD 激活过滤（RBAC2）：服务不可用（测试构造/异常装配）时原样返回
     */
    private fun applyDsdActivationFilter(
        roles: List<net.uiam.authz.domain.entity.RoleEntity>,
        tokenTenantId: Long?
    ): List<net.uiam.authz.domain.entity.RoleEntity> {
        val service = sodConstraintService ?: return roles
        val result = service.filterDsdActivationConflicts(roles, tokenTenantId)
        result.droppedRoles.forEach { dropped ->
            logger.warn(
                "DSD 激活冲突裁剪: 角色 [{}] 与 [{}] 互斥，本会话仅激活后者 (constraint={})",
                dropped.role.code, dropped.keptCounterpart.code, dropped.constraint.uuid
            )
        }
        return result.keptRoles
    }

    /**
     * JWT 认证转换器（用于 OAuth2 Resource Server）
     */
    @Bean
    @Primary
    open fun jwtAuthenticationConverter(
        jwtGrantedAuthoritiesConverter: org.springframework.core.convert.converter.Converter<
                org.springframework.security.oauth2.jwt.Jwt,
                Collection<org.springframework.security.core.GrantedAuthority>
                >
    ): JwtAuthenticationConverter {
        val converter = org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter()
        converter.setJwtGrantedAuthoritiesConverter(jwtGrantedAuthoritiesConverter)
        return converter
    }

    /**
     * 默认安全过滤器链
     *
     * 优先级为 2（低于 OAuth2 授权服务器的过滤器链）
     * 处理所有非 OAuth2 端点的安全规则
     */
    @Bean
    @Order(2)
    open fun defaultSecurityFilterChain(
        http: HttpSecurity,
        jwtDecoder: JwtDecoder,
        activeTokenService: ActiveTokenServiceImpl,
        jwtGrantedAuthoritiesConverter: org.springframework.core.convert.converter.Converter<
                org.springframework.security.oauth2.jwt.Jwt,
                Collection<org.springframework.security.core.GrantedAuthority>
                >,
        jwtAuthenticationConverter: JwtAuthenticationConverter,
        corsConfigurationSource: org.springframework.web.cors.CorsConfigurationSource,
        @Qualifier("handlerExceptionResolver") exceptionResolvers: ObjectProvider<HandlerExceptionResolver>,
    ): SecurityFilterChain {
        http
            // 0. 拒绝出口走统一错误出口（problem+json，R12b）。
            // Spring Security 默认只写状态码、响应体为空：未登录 401 与已登录无权限 403 都拿不到业务码。
            // 这里显式设定的两个出口对整条链生效（下方 oauth2ResourceServer 的 DSL 顺序不改变这一点）。
            .exceptionHandling { handling ->
                handling
                    .authenticationEntryPoint(ProblemAuthenticationEntryPoint(exceptionResolvers))
                    .accessDeniedHandler(ProblemAccessDeniedHandler(exceptionResolvers))
            }
            // 1. 先添加 JWT 认证过滤器（含 Token 黑名单检查）
            // 必须在 SpaceContextFilter 之前执行，以便 SecurityContext 中有 authentication
            .addFilterBefore(
                JwtAuthenticationFilter(
                    jwtDecoder,
                    activeTokenService,
                    tokenBlacklistService,
                    jwtGrantedAuthoritiesConverter,
                    exceptionResolvers,
                    runCatching { dpopProofValidatorProvider?.ifAvailable }.getOrNull(),
                ),
                org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter::class.java
            )
            // 2. 添加 Bearer Token 路由过滤器（在 JwtAuthenticationFilter 之前）
            // 从 Authorization header 中提取 token，按前缀分发（JWT / API Key）
            .addFilterBefore(
                BearerTokenRouterFilter(),
                net.uiam.authn.filter.JwtAuthenticationFilter::class.java
            )
            // 3. 添加 Personal API Key 认证过滤器（在 JwtAuthenticationFilter 之后）
            .addFilterAfter(
                personalApiKeyAuthFilter,
                net.uiam.authn.filter.JwtAuthenticationFilter::class.java
            )
            // 4. 添加统一上下文过滤器（Space + Tenant + User，在 JwtAuthenticationFilter 之后）
            .addFilterAfter(
                spaceContextFilter,
                net.uiam.authn.filter.JwtAuthenticationFilter::class.java
            )
            // 5. 添加 Connector API 速率限制过滤器（在所有认证过滤器之前，对公开端点生效）
            .addFilterBefore(
                connectorRateLimitFilter,
                org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter::class.java
            )
            // 授权规则 - 三层 API 架构
            // 授权规则 - 三层 API 架构
            // 重要：更具体的规则必须放在更通用的规则之前
            .authorizeHttpRequests { authorize ->
                authorize
                    // ========== 社交绑定自助管理（仅本人） ==========
                    // 绑定 / 解绑 / 列举必须登录：目标身份由 ConnectorController 比对 JWT 的 identity_uuid。
                    // 必须排在下方 /v1/connectors/** 的通配 permitAll 之前（先匹配先生效）；
                    // 登录链路（callback / auth-url / redirect-callback 等）仍匿名可达。
                    .requestMatchers("/v1/connectors/*/bind", "/v1/connectors/identities").authenticated()

                    // ========== OAuth2/OIDC 交互端点（需有效人类 Bearer JWT） ==========
                    // 显式要求认证：/v1/auth/authorize、/v1/auth/authorize/params、/v1/auth/consent
                    // 必须经过 JwtAuthenticationFilter 并持有有效认证（与 /v1/auth/authorize/validate 区分）。
                    .requestMatchers(
                        "/v1/auth/authorize",
                        "/v1/auth/authorize/params",
                        "/v1/auth/consent",
                    ).authenticated()

                    // ========== 公开端点 ==========
                    // 允许访问 API 文档相关路径
                    .requestMatchers(
                        // OpenAPI JSON 规范
                        "/v3/api-docs/**",
                        "/v3/api-docs",
                        // SpringDoc Swagger UI
                        "/swagger-ui/**",
                        "/swagger-ui.html",
                        // Scalar UI（Spring Boot 4.x 支持）
                        "/scalar/**",
                        "/scalar",
                        // Knife4j UI（仅 Spring Boot 3.x）
                        "/doc.html",
                        // 静态资源
                        "/webjars/**",
                        "/swagger-resources/**",
                        "/favicon.ico",
                        "/error",
                        // 健康检查
                        "/v1/health",
                        "/actuator/health",
                        "/actuator/prometheus",
                        // API 根路径
                        "/v1/",
                        // 登录 / 注册 / 找回密码 / 验证码（显式匿名路径，严禁 /v1/auth/** 通配放行）
                        "/v1/auth/login-options",
                        "/v1/auth/mfa/verify",
                        "/v1/auth/available-tenants",
                        "/v1/auth/authorize/validate",
                        "/v1/auth/me",
                        "/v1/login",
                        "/v1/refresh",
                        "/v1/register",
                        "/v1/invite/*",
                        "/v1/user/password/reset/**",
                        // 一次性密码改密（HR 签发流，D6）：未登录可调用，照 /reset/* 放行方式
                        "/v1/user/password/one-time/change",
                        "/v1/captcha",
                        "/v1/captcha/**",
                        // OIDC/OAuth2 全局端点
                        "/v1/oidc/**",
                        // 公开 API（无需认证）
                        "/api/public/**",
                        // 公开空间信息（登录页展示用）
                        "/v1/public/spaces/**",
                        // API Key 内省端点（第三方服务验证 SK，无需认证）
                        "/v1/api-keys/introspect",
                        "/v1/connectors/**",  // 社交登录连接器（登录页无 JWT）
                        "/v1/outbound-oauth/callback",  // 2B 出站 3LO OAuth 浏览器回调（单次随机 state 消费）
                        "/.well-known/ssf-configuration",
                        "/.well-known/agent-card.json",
                        "/oauth2/workload-token"
                    ).permitAll()

                    // ========== 扫码确认登录（spec §6） ==========
                    // 仅 create + poll 公开（服务层按 IP 限流兜底）；confirm/deny 不在此列，
                    // 落入下方 /v1/** authenticated（需任意有效人类 JWT）
                    .requestMatchers(
                        org.springframework.http.HttpMethod.POST, "/v1/authn/qr/sessions"
                    ).permitAll()
                    .requestMatchers(
                        org.springframework.http.HttpMethod.GET, "/v1/authn/qr/sessions/*"
                    ).permitAll()

                    // ========== Bridge 一次性票据（task-6，spec §3.1） ==========
                    // 整页跳转型社交登录回跳托管页的令牌交换（60s 一次性，服务层读取即删）；
                    // 方法级精确路径只增：consume 之外不开放
                    .requestMatchers(
                        org.springframework.http.HttpMethod.POST, "/v1/authn/bridge/consume"
                    ).permitAll()

                    // ========== 托管页匿名 Passkey 断言（task-7，spec §3） ==========
                    // 托管登录页（无 JWT）passkey ceremony：仅 assertion（登录）两步公开；
                    // attestation/*（注册）与 credentials 管理端点必须在登录态——不在此列，
                    // 落入下方 /v1 通配 authenticated 基线
                    .requestMatchers(
                        org.springframework.http.HttpMethod.POST, "/v1/authn/passkey/assertion/options"
                    ).permitAll()
                    .requestMatchers(
                        org.springframework.http.HttpMethod.POST, "/v1/authn/passkey/assertion/result"
                    ).permitAll()

                    // ========== 托管页匿名租户选择（task-7） ==========
                    // selectionToken 是账密登录响应下发的一次性免密凭据（5min），凭它换目标
                    // 租户 token；完整重登路径（identifier+password）仍走 /v1/login 既有公开入口
                    .requestMatchers(
                        org.springframework.http.HttpMethod.POST, "/v1/login/select-tenant"
                    ).permitAll()

                    // ========== 认证 flow 执行面（task-11，spec §6.2） ==========
                    // 登录页（无 JWT）驱动 flow 的匿名可访问面：创建会话（POST）、断点恢复
                    // （GET /{flowToken}）、执行当前 stage（POST /{flowToken}/stages/{bindingUuid}）
                    // 前缀通配一并放行；安全语义（flow token 一次性、防爆破锁定、stage 重试封顶）
                    // 由 FlowEngine 承担，与上方既有匿名 POST 端点同段同口径（CSRF 默认 mode=ignore）
                    .requestMatchers("/v1/authn/flow-instances/**").permitAll()

                    // RFC 9728：protected resource metadata 公开可读（spec §6.5）
                    .requestMatchers("/.well-known/oauth-protected-resource").permitAll()

                    // RFC 7591：动态客户端注册端点（S091）——permitAll 放行到 controller，
                    // 认证在端点内完成（Authorization: Bearer rt-… 初始访问令牌，或部署级
                    // 开关管控的受限开放注册）；错误体对齐 RFC 7591，不走全局异常形状。
                    // BearerTokenRouterFilter 已把 rt- 标记为 REGISTRATION_TOKEN，
                    // JwtAuthenticationFilter 跳过解析，不会误伤 anonymous 链路。
                    .requestMatchers(
                        org.springframework.http.HttpMethod.POST, "/oidc/register"
                    ).permitAll()

                    // ========== Header 协议 userinfo（app-protocol-adapter task-7） ==========
                    // oauth2-proxy 等反向代理直连的自校验端点：permitAll 放行到 controller，
                    // 由 HeaderUserinfoController 自行解析/校验 Bearer access token
                    // （缺失/无效 → 401；token 签发方是本系统 SAS，与 /v1/** 基线的 JWT 同源）。
                    // 仅精确放行该路径（GET），不放宽其他 /v1/** 规则。
                    .requestMatchers(
                        org.springframework.http.HttpMethod.GET, "/v1/header/userinfo"
                    ).permitAll()

                    // ========== 部署级公开路径扩展（integration-scenarios 015） ==========
                    // uiam.security.public-paths.additional-paths：只增不减的匿名放行清单，
                    // 供部署侧声明扩展公开端点（如将来 PORTAL 访客层），新增有配置评审痕迹；
                    // 位于 /v1/** authenticated 与 denyAll 之前，追加路径不被兜底规则覆盖。
                    .apply {
                        publicPathsProperties?.effectivePaths()?.forEach { path ->
                            authorize.requestMatchers(path).permitAll()
                        }
                    }

                    // ========== 系统初始化接口（必须公开） ==========
                    // 必须放在 /sysv1/** 规则之前，否则会被覆盖
                    //
                    // 嵌入式单租户模式：不存在 system 平台租户，整个 /sysv1 收敛为
                    // 「仅健康检查放行、其余 denyAll」；过滤器层（TenantResolverFilter）
                    // 对 /sysv1 的拦截是第二道封堵，两层独立生效。
                    if (embeddedProperties.enabled) {
                        authorize
                            .requestMatchers("/sysv1/health/**").permitAll()
                            .requestMatchers("/sysv1/**").denyAll()
                    } else {
                        authorize
                            .requestMatchers(
                                "/sysv1/system/**",   // 系统初始化相关接口
                                "/sysv1/health/**"    // 系统健康检查（如果有）
                            ).permitAll()

                        // ========== 企业开通编排接口（tenant_provisioner 专用） ==========
                        // 必须放在 /sysv1/** 规则之前；机器主体无 user_id claim，
                        // 过不了 /sysv1/** 的 RequestContext.isSystemAdmin()，故走 authorities 判定
                        authorize
                            .requestMatchers("/sysv1/tenants/provision", "/sysv1/tenants/*/admin")
                            .access { authentication, _ ->
                                val allowed = try {
                                    canAccessProvisionApi(
                                        authentication.get().authorities.mapNotNull { it.authority }
                                    )
                                } catch (e: Exception) {
                                    false
                                }
                                org.springframework.security.authorization.AuthorizationDecision(allowed)
                            }

                        // ========== 系统信息接口（需要认证） ==========
                        // 所有认证用户都可以查看系统信息
                        authorize.requestMatchers("/sysv1/system-info").authenticated()

                        // ========== 系统管理员 API (/sysv1/*) ==========
                        // 需要系统租户上下文（平台管理员）
                        // 注意：/sysv1/system/** 已在上面设置为公开访问，不会被此规则匹配
                        authorize.requestMatchers("/sysv1/**").access { authentication, _ ->
                            // 检查当前用户是否是系统租户的管理员
                            val isSystemAdmin = try {
                                RequestContext.isSystemAdmin()
                            } catch (e: Exception) {
                                false
                            }
                            org.springframework.security.authorization.AuthorizationDecision(isSystemAdmin)
                        }
                    }

                    // ========== 租户管理员 API (/admv1/*) ==========
                    // 需要租户管理员角色，且必须在非 system 的租户上下文中访问
                    .requestMatchers("/admv1/**").access { authentication, _ ->
                        val authorities = authentication.get().authorities
                        logger.debug("=== /admv1/** 授权检查 ===")
                        logger.debug("  Authorities: ${authorities.map { it.authority }}")
                        logger.debug("  RequestContext: ${RequestContext.getSummary()}")
                        logger.debug("  hasRequestContext: ${hasRequestContext()}")
                        logger.debug("  canAccessTenantAdminApi: ${canAccessTenantAdminApi(authorities)}")

                        org.springframework.security.authorization.AuthorizationDecision(
                            canAccessTenantAdminApi(authorities)
                        )
                    }

                    // ========== 网关决策端点 (/v1/decisions) (GW-1) ==========
                    // 失效/缺失 token 由过滤链入口直接 401；有效 token 进入 DecisionController。
                    // 专用规则须位于下方 /v1/** authenticated 之前，否则被通配规则遮蔽（first-match 语义）。
                    .requestMatchers("/v1/decisions").authenticated()

                    // ========== 普通用户 API (/v1/*) ==========
                    // 需要认证（任何角色）
                    .requestMatchers("/v1/**").authenticated()

                    // ========== MCP 端点 (/mcp) (P4 + P5) ==========
                    // 认证 + 准入守卫：非 JWT 主体（匿名/API Key）一律拒绝，
                    // aud 必须（可配）包含 resource indicator，
                    // 机器主体 AIC 状态必须 REGISTERED（spec §7 #1/#2 准入侧）。
                    // 工具级授权仍在 ToolExecutionService 层按 required_permission 检查。
                    .requestMatchers("/mcp/**").access { authentication, _ ->
                        val jwt = (authentication.get() as? JwtAuthenticationToken)?.token
                        val denial = when {
                            jwt == null -> "NOT_AUTHENTICATED"
                            else -> mcpAccessGuard.check(jwt)
                        }
                        if (denial != null) {
                            logger.warn("MCP admission denied: reason={}, sub={}", denial, jwt?.subject)
                        }
                        org.springframework.security.authorization.AuthorizationDecision(denial == null)
                    }

                    // ========== 其他请求 ==========
                    // 默认拒绝所有未显式声明的路径，避免匿名放行
                    .anyRequest().denyAll()
            }
            // 配置 JWT 认证管理器，使用自定义的 converter
            // 必须在 authorizeHttpRequests 之后配置，否则会拦截公开路径
            .oauth2ResourceServer { oauth2 ->
                oauth2
                    .jwt { jwt ->
                        jwt.decoder(jwtDecoder)
                        jwt.jwtAuthenticationConverter(jwtAuthenticationConverter)
                    }
                    // 禁用默认的 BearerTokenAuthenticationFilter，使用我们自定义的 JwtAuthenticationFilter
                    .bearerTokenResolver { _ -> null }
            }
            // 无状态 SPA 架构（Zero SSR & Zero Cookies）：不创建 HttpSession、不缓存未认证请求、禁用 CSRF
            .sessionManagement { session ->
                session.sessionCreationPolicy(
                    org.springframework.security.config.http.SessionCreationPolicy.STATELESS
                )
            }
            .requestCache { cache ->
                cache.disable()
            }
            // CORS 配置（启用 Spring Security CORS 支持）
            .cors { cors ->
                cors.configurationSource(corsConfigurationSource)
            }
            // CSRF 保护配置（无状态 Bearer Token API 统一禁用）
            .csrf { csrf ->
                csrf.disable()
            }
            // 安全响应头配置
            .headers { headers ->
                headers
                    // 点击劫持防护：禁止 iframe 嵌入
                    .frameOptions { frame -> frame.deny() }
                    // MIME 嗅探防护
                    .contentTypeOptions { ct -> ct }
                    // HSTS：强制 HTTPS（生产环境生效，max-age=1年）
                    .httpStrictTransportSecurity { hsts ->
                        hsts.includeSubDomains(true).maxAgeInSeconds(31536000).preload(true)
                    }
                    // CSP 策略
                    .contentSecurityPolicy { csp ->
                        csp.policyDirectives(
                            "default-src 'self'; " +
                            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; " +
                            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
                            "font-src 'self' https://fonts.gstatic.com; " +
                            "img-src 'self' data: https:; " +
                            "connect-src 'self' https: wss:; " +
                            "frame-ancestors 'none'; " +
                            "base-uri 'self'; " +
                            "form-action 'self'"
                        )
                    }
            }

        return http.build()
    }

    /**
     * 065：按 token 租户裁剪角色加载。
     *
     * 本转换器执行时 SpaceContextFilter 尚未建立租户上下文，直接查询会让
     * `selectAllEffectiveRoles` 的 andTenantScoped 谓词失效 → 多租户用户的
     * 各租户角色被合并进同一 authorities（A 租户身份携带 B 租户的 tenant_admin）。
     * 以 JWT tenant_id claim 为权威租户包裹查询，跨租户角色从此不进 authorities。
     */
    private fun loadRolesTenantScoped(
        tokenTenantId: Long?,
        subjectId: Long
    ): List<net.uiam.authz.domain.entity.RoleEntity> {
        return if (tokenTenantId != null) {
            net.uiam.core.context.runWithTenantId(tokenTenantId) {
                subjectRoleRepository.selectAllEffectiveRoles(subjectId)
            }
        } else {
            subjectRoleRepository.selectAllEffectiveRoles(subjectId)
        }
    }

    /**
     * 判断当前请求是否允许访问租户管理员 API
     */
    internal fun canAccessTenantAdminApi(authorities: Collection<GrantedAuthority>): Boolean {
        // 系统管理员可在任何“已解析租户上下文”下访问 /admv1/**（含 system 租户上下文）
        if (hasSuperSystemAdminRole(authorities)) {
            return hasRequestContext()
        }

        // 租户管理员只需要有租户上下文即可（不限制是否为系统租户）
        val hasTenantAdminRole = hasAnyTenantAdminRole(authorities)
        val hasTenantScope = hasRequestContext()
        return hasTenantAdminRole && hasTenantScope
    }

    /**
     * 判断当前认证是否具备租户/空间管理员角色
     *
     * tenant_admin 和 space_admin 均可通过 admv1 API 管理租户资源
     */
    internal fun hasAnyTenantAdminRole(authorities: Collection<GrantedAuthority>): Boolean {
        return authorities.any {
            it.authority == "ROLE_tenant_admin"
                    || it.authority == "ROLE_space_admin"
        }
    }

    /**
     * 判断当前认证是否具备系统管理员角色
     */
    internal fun hasSuperSystemAdminRole(authorities: Collection<GrantedAuthority>): Boolean {
        return authorities.any { it.authority == "ROLE_system_admin" }
    }

    /**
     * 判断当前是否具备租户上下文
     */
    internal fun hasRequestContext(): Boolean {
        return try {
            // tenantId 或 tenantCode 只要有一个存在就认为有租户上下文
            val tenantId = RequestContext.getTenantId()
            val tenantCode = RequestContext.getTenantCode()
            tenantId != null || tenantCode.isNotBlank()
        } catch (e: Exception) {
            false
        }
    }

    /**
     * 判断当前是否处于可访问租户管理 API 的租户上下文
     */
    internal fun hasNonSystemRequestContext(): Boolean {
        return try {
            val tenantId = RequestContext.getTenantId()
            val tenantCode = RequestContext.getTenantCode()
            val hasTenant = tenantId != null || tenantCode.isNotBlank()
            hasTenant && !RequestContext.isSystemTenant()
        } catch (e: Exception) {
            false
        }
    }

    /**
     * CORS 配置源（078：消费 `uiam.security.cors`）
     *
     * 此前硬编码 `allowCredentials(true) + addAllowedOriginPattern("*")`——任意网站
     * 都能携带凭据跨域访问 uiam API 并读取响应。现在：
     * - 白名单来源（非 "*"）按精确 origin 放行；
     * - 显式 "*" 保持旧行为（originPattern），供开发期选择，生产应配具体域名；
     * - enabled=false 时不注册任何 CORS 规则（默认拒绝跨域）。
     */
    // 须注册为 Bean：TenantResolverFilter 按类型注入 CorsConfigurationSource
    @Bean
    open fun corsConfigurationSource(): org.springframework.web.cors.CorsConfigurationSource {
        val source = org.springframework.web.cors.UrlBasedCorsConfigurationSource()
        if (!corsProperties.enabled) {
            return source
        }
        corsProperties.validate()
        val corsConfiguration = org.springframework.web.cors.CorsConfiguration()

        // 允许发送凭证（Cookie、Authorization 等）
        corsConfiguration.setAllowCredentials(corsProperties.allowCredentials)

        // 请求头 / 方法：默认 "*"，可经配置收窄
        corsProperties.allowedHeaders.forEach(corsConfiguration::addAllowedHeader)
        corsProperties.allowedMethods.forEach(corsConfiguration::addAllowedMethod)

        // 来源：精确域名优先；显式 "*" 走 originPattern（兼容 allow-credentials 组合）
        for (origin in corsProperties.allowedOrigins) {
            if (origin == "*") {
                logger.warn("uiam.security.cors.allowed-origins 含通配 \"*\"（等价任意来源带凭据）；仅建议开发环境使用")
                corsConfiguration.addAllowedOriginPattern(origin)
            } else {
                corsConfiguration.addAllowedOrigin(origin)
            }
        }

        // 暴露的响应头（允许前端读取的响应头）
        corsConfiguration.addExposedHeader("Authorization")
        corsConfiguration.addExposedHeader("Content-Type")
        corsConfiguration.addExposedHeader("X-Total-Count")

        // 预检请求的有效期（秒）
        corsConfiguration.maxAge = corsProperties.maxAgeSeconds

        source.registerCorsConfiguration("/**", corsConfiguration)
        return source
    }

    /**
     * 密码编码器
     *
     * 使用 BCryptPasswordEncoder 进行密码加密
     *
     * BCrypt 特性：
     * - 自动加盐，每次加密结果不同
     * - 抗彩虹表攻击
     * - 适合密码存储场景
     *
     * 强度说明：
     * - 使用固定强度 10（推荐值，约 100ms 计算）
     * - 不使用空间级别的动态强度，因为：
     *   1. 不同强度加密的密码无法互相验证
     *   2. 用户切换空间时会导致验证失败
     *   3. strength=10 已足够安全
     *
     * 空间级别的密码策略通过 PasswordValidator 实现（验证逻辑）
     */
    @Bean
    @Primary
    open fun passwordEncoder(): PasswordEncoder {
        // 使用固定强度 10，确保所有密码使用相同加密方式
        return BCryptPasswordEncoder(10)
    }

    companion object {
        /** 企业开通编排专用角色（spec 2026-09-07 A5；种子见 data/23-init-tenant-provisioner.yaml） */
        const val PROVISIONER_ROLE = "ROLE_tenant_provisioner"

        /** /sysv1/tenants/provision 族接口准入：system_admin（人类兜底）或 tenant_provisioner（M2M 最小权限） */
        fun canAccessProvisionApi(authorities: List<String>): Boolean =
            authorities.contains("ROLE_system_admin") || authorities.contains(PROVISIONER_ROLE)

        private val ALLOWED_SELF_PRINCIPAL_TYPES: Set<String> = setOf("user", "machine", "client", "agent")

        /** B9 隔离守卫：识别外锚定执行令牌（`external_execution=true` 或非 UIAM 内置主体类型）。 */
        @JvmStatic
        internal fun isExternalExecutionToken(jwt: org.springframework.security.oauth2.jwt.Jwt): Boolean {
            val externalFlag = jwt.claims["external_execution"]
            val isExternal = externalFlag == true ||
                externalFlag?.toString()?.equals("true", ignoreCase = true) == true
            val principalType = jwt.claims["principal_type"]?.toString()?.takeIf { it.isNotBlank() }
            val isUnknownPrincipalType = principalType != null && principalType !in ALLOWED_SELF_PRINCIPAL_TYPES
            return isExternal || isUnknownPrincipalType
        }
    }
}
