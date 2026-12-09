package net.uiam.authn.controller

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.authn.domain.req.IdentityLoginReq
import net.uiam.authn.domain.req.LogoutAllReq
import net.uiam.authn.domain.req.RefreshTokenReq
import net.uiam.authn.domain.resp.LoginResp
import net.uiam.authn.domain.resp.UserInfo
import net.uiam.authn.service.IIdentityLoginService
import net.uiam.authn.service.ISessionManagementService
import net.uiam.authn.domain.resp.SessionInfo
import net.uiam.authn.service.ITokenRevocationService
import net.uiam.authn.service.IUserSessionService
import net.uiam.authn.service.ITokenService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import org.slf4j.LoggerFactory
import net.uiam.core.exception.throwError
import net.uiam.core.domain.enums.ErrorCodeEnum
import org.springframework.web.bind.annotation.*
import jakarta.servlet.http.HttpServletRequest
import jakarta.validation.Valid
import net.uiam.authn.util.DeviceUtils

/**
 * 认证控制器
 *
 * 提供认证相关的 API 接口
 *
 * 注意：用户登录请使用标准 OIDC 端点：
 * - 授权码模式：/oidc/authorize
 * - 密码模式：/oidc/token?grant_type=password
 * - 刷新令牌：/oidc/token?grant_type=refresh_token
 *
 * @author UIAM Team
 */
@Tag(name = "🔐 认证授权", description = "用户认证、登出、Token 撤销等接口")
@RestController
@RequestMapping("/v1")
class AuthController(
    private val identityLoginService: IIdentityLoginService,
    private val tokenService: ITokenService,
    private val sessionManagementService: ISessionManagementService,
    private val tokenRevocationService: ITokenRevocationService,
    private val userSessionService: IUserSessionService,
    private val membershipBaseService: IMembershipBaseService,
    private val mfaService: net.uiam.authn.service.IMfaService,
    private val mfaPendingTokenService: net.uiam.authn.service.MfaPendingTokenService,
    private val tenantSwitchService: net.uiam.authn.service.impl.TenantSwitchService,
    private val permissionContext: net.uiam.authz.security.PermissionContext,
    private val loginSecurityProperties: net.uiam.authn.config.LoginSecurityProperties,
) {

    companion object {
        private const val BEARER_PREFIX = "Bearer "

        /** 单用户最大并发会话数（超出淘汰最旧） */
        private const val DEFAULT_MAX_SESSIONS = 10
    }

    private val logger = LoggerFactory.getLogger(AuthController::class.java)

    /**
     * 用户登录（使用新身份模型）
     *
     * POST /v1/login
     *
     * 基于 identity + membership + credential 三层模型
     *
     * **已废弃**：新接入请使用认证流程编排 API（POST /v1/authn/flow-instances 创建
     * 认证会话，按下发 stage 逐步推进），迁移指引见
     * `docs/deprecations/2026-09-authn-flow-migration.md`。
     *
     * 迁移窗口语义：本版本仅标记废弃，不移除；端点行为保持不变（等价性回归覆盖），
     * 至少保留 2 个大版本后再评估下线。
     *
     * @param request 登录请求
     * @param request HttpServletRequest
     * @return 登录响应
     */
    @Deprecated(
        "使用 POST /v1/authn/flow-instances 认证流程编排；迁移指引见 docs/deprecations/2026-09-authn-flow-migration.md",
        replaceWith = ReplaceWith("认证流程编排 API")
    )
    @Suppress("DEPRECATION") // 端点本体即废弃面，保留对已废弃 service 入口的既有调用（行为不变）
    @Operation(
        summary = "用户登录",
        description = "使用邮箱/手机号/用户名和密码登录（基于新身份模型）"
    )
    @PostMapping("/login")
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.LOGIN,
        module = "认证",
        description = "用户登录",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = true,
        recordBody = false,
        sensitiveFields = ["password"]
    )
    fun login(
        @Valid @RequestBody request: IdentityLoginReq,
        httpRequest: HttpServletRequest
    ): LoginResp {
        // 执行身份登录
        val loginResp = identityLoginService.login(request)

        // 登录成功后创建会话记录
        recordLoginSession(loginResp, httpRequest)

        return loginResp
    }

    /**
     * MFA 二次验证
     *
     * POST /v1/auth/mfa/verify
     *
     * 当登录返回 requiresMfa=true 时，前端调用此端点提交 MFA 验证码。
     * 验证通过后签发真实 Token。
     *
     * **已废弃**：新接入请使用认证流程编排 API（MFA 验证对应 MFA_VALIDATE stage，
     * 由 flow-instances 端点统一驱动），迁移指引见
     * `docs/deprecations/2026-09-authn-flow-migration.md`。
     *
     * 迁移窗口语义：本版本仅标记废弃，不移除；端点行为保持不变（等价性回归覆盖），
     * 至少保留 2 个大版本后再评估下线。
     *
     * @param request MFA 验证请求
     * @return 登录响应（含真实 Token）
     */
    @Deprecated(
        "使用 POST /v1/authn/flow-instances 认证流程编排；迁移指引见 docs/deprecations/2026-09-authn-flow-migration.md",
        replaceWith = ReplaceWith("认证流程编排 API")
    )
    @Operation(
        summary = "MFA 二次验证",
        description = "登录返回 requiresMfa=true 时，提交 MFA 验证码换取真实 Token"
    )
    @PostMapping("/auth/mfa/verify")
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.LOGIN,
        module = "认证",
        description = "MFA 二次验证",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = true,
        recordBody = false,
        sensitiveFields = ["code"]
    )
    fun verifyMfa(@RequestBody request: MfaVerifyReq): LoginResp {
        // 1. 非破坏性读取登录上下文（消费推迟到验证成功——此前 get-then-throw 导致
        //    验证码输错一次就得整段重新登录）
        val ctx = mfaPendingTokenService.peekPendingToken(request.mfaToken)
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "MFA 凭证无效或已过期")

        logger.info("MFA 验证请求: userId={}, username={}", ctx.userId, ctx.username)

        // 2. 验证 MFA 码（失败计数封顶，防 6 位码在线爆破）
        val mfaResult = mfaService.verifyMfaCode(ctx.userId, request.code)
        if (!mfaResult.success) {
            val failures = mfaPendingTokenService.recordVerifyFailure(request.mfaToken)
            logger.warn("MFA 验证失败: userId={}, failures={}", ctx.userId, failures)
            if (failures < 0) {
                throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "MFA 验证码错误次数过多，请重新登录")
            }
            throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "MFA 验证码错误")
        }

        // 3. 验证通过，原子消费临时凭证
        mfaPendingTokenService.consumePendingToken(request.mfaToken)

        // 4. 装配 membership（提前到签发前，供 identity_uuid claim 取值）
        val membership = membershipBaseService.getById(ctx.userId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在: ${ctx.userId}")

        // 5. 签发真实 Token
        val loginClientId = "${ctx.tenantCode ?: "system"}-login-client"
        val tokenResp = tokenService.generateToken(
            userId = ctx.userId,
            username = ctx.username,
            tenantCode = ctx.tenantCode,
            tenantId = ctx.tenantId,
            tenantName = ctx.tenantName,
            clientId = loginClientId,
            // identity_uuid 锚点：MembershipResp.identityId 即 identity 的 uuid
            // （MembershipBaseServiceImpl.toResp: resolveIdentityUuid → IdentityEntity.uuid），非内部雪花 Long
            extraClaims = buildMap {
                membership.identityId?.takeIf { it.isNotBlank() }?.let { put("identity_uuid", it) }
            }
        )

        logger.info("MFA 验证成功，签发 Token: userId={}", ctx.userId)

        return LoginResp(
            accessToken = tokenResp.accessToken,
            refreshToken = tokenResp.refreshToken ?: "",
            tokenType = tokenResp.tokenType,
            expiresIn = tokenResp.expiresIn,
            user = UserInfo(
                userId = membership.id ?: ctx.userId.toString(),
                username = membership.username ?: ctx.username,
                nickname = null,
                email = null,
                phone = null,
                avatar = null,
                tenantId = membership.tenantId,
                tenantCode = ctx.tenantCode,
                tenantName = ctx.tenantName,
                spaceId = membership.spaceId,
            ),
        )
    }

    /**
     *
     * POST /v1/login/select-tenant
     *
     * 用户在登录后选择租户，使用该租户签发 Token
     *
     * **已废弃**：新接入请使用认证流程编排 API（租户选择对应 TENANT_SELECTION stage，
     * 由 flow-instances 端点统一驱动），迁移指引见
     * `docs/deprecations/2026-09-authn-flow-migration.md`。
     *
     * 迁移窗口语义：本版本仅标记废弃，不移除；端点行为保持不变（等价性回归覆盖），
     * 至少保留 2 个大版本后再评估下线。
     *
     * @param request 租户选择登录请求
     * @param request HttpServletRequest
     * @return 登录响应
     */
    @Deprecated(
        "使用 POST /v1/authn/flow-instances 认证流程编排；迁移指引见 docs/deprecations/2026-09-authn-flow-migration.md",
        replaceWith = ReplaceWith("认证流程编排 API")
    )
    @Suppress("DEPRECATION") // 端点本体即废弃面，保留对已废弃 service 入口的既有调用（行为不变）
    @Operation(
        summary = "选择租户并登录",
        description = "用户在登录后选择租户，使用该租户的默认应用签发 Token"
    )
    @PostMapping("/login/select-tenant")
    fun loginWithSelectedTenant(
        @RequestBody request: SelectTenantLoginReq,
        httpRequest: HttpServletRequest
    ): LoginResp {
        logger.info("租户选择登录请求: identifier={}, tenantCode={}, spaceCode={}, viaSelectionToken={}",
            request.identifier, request.tenantCode, request.spaceCode, request.selectionToken != null)

        val loginResp = if (request.selectionToken != null) {
            // 免密路径：凭登录时下发的 selectionToken 换取目标租户 token
            val identifier = request.identifier
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "selectionToken 方式必须携带 identifier")
            identityLoginService.loginWithSelectionToken(
                selectionToken = request.selectionToken,
                identifier = identifier,
                tenantCode = request.tenantCode,
                spaceCode = request.spaceCode
            )
        } else {
            // 完整重登路径：identifier + password
            val identifier = request.identifier
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "缺少 selectionToken 时必须携带 identifier")
            val password = request.password
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "缺少 selectionToken 时必须携带 password")

            identityLoginService.loginWithTenant(
                request = IdentityLoginReq(
                    identifier = identifier,
                    password = password,
                    tenantCode = null  // 不在原始请求中提供，通过 loginWithTenant 方法处理
                ),
                tenantCode = request.tenantCode,
                spaceCode = request.spaceCode
            )
        }

        // 登录成功后创建会话记录（与 login() 同一登记逻辑）
        recordLoginSession(loginResp, httpRequest)

        return loginResp
    }

    /**
     * 查询用户可用的租户列表
     *
     * POST /v1/auth/available-tenants
     *
     * 根据邮箱/手机号查询用户在哪些租户中有成员关系
     *
     * @param identifier 登录标识符（邮箱/手机号）
     * @return 可用的租户列表
     */
    @Operation(
        summary = "查询可用租户",
        description = "根据邮箱/手机号查询用户在哪些租户中有成员关系，用于登录前显示租户选择器"
    )
    @PostMapping("/auth/available-tenants")
    fun getAvailableTenants(
        @Parameter(description = "登录标识符（邮箱/手机号）", required = true)
        @RequestParam identifier: String
    ): AvailableTenantsResp {
        val tenants = identityLoginService.getAvailableTenants(identifier)

        return AvailableTenantsResp(
            identifier = identifier,
            tenants = tenants.map { tenantInfo ->
                AvailableTenantInfo(
                    id = tenantInfo.id,
                    code = tenantInfo.code,
                    name = tenantInfo.name,
                    logo = tenantInfo.logo
                )
            },
            count = tenants.size
        )
    }

    /**
     * GET /v1/auth/available-tenants
     *
     * [getAvailableTenants] 的 GET 别名，行为完全等价。
     *
     * 添加 GET 的理由：该方法本质是只读查询（idempotent read），按 HTTP 语义应使用 GET；
     * 同时部分消费方（如外部编排平台 的 enterprise preset）通过 GET 调用本端点。
     * 保留 POST 以保证向后兼容。
     *
     * 注意：identifier 是邮箱/手机号，会出现在 URL query string 里。生产环境的 nginx/网关访问日志
     * 不应记录 query string，或对该路径做日志脱敏。
     */
    @Operation(
        summary = "查询可用租户（GET 别名）",
        description = "与 POST /v1/auth/available-tenants 行为等价；HTTP 语义上更准确"
    )
    @GetMapping("/auth/available-tenants")
    fun getAvailableTenantsByGet(
        @Parameter(description = "登录标识符（邮箱/手机号）", required = true)
        @RequestParam identifier: String
    ): AvailableTenantsResp = getAvailableTenants(identifier)

    /**
     * 刷新Token
     *
     * POST /v1/refresh
     *
     * @param request 刷新令牌请求
     * @return 新的登录响应
     */
    @Operation(
        summary = "刷新Token",
        description = "使用刷新令牌获取新的访问令牌"
    )
    // 005：refresh 留痕（此前 token 端点零审计，静默续期异常只能翻应用日志）；
    // recordParams=false——refresh token 属凭证材料，绝不落审计参数
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.TOKEN_REFRESH,
        module = "认证",
        description = "刷新令牌",
        riskLevel = RiskLevelEnum.LOW,
        recordParams = false
    )
    @PostMapping("/refresh")
    fun refreshToken(
        @Valid @RequestBody request: RefreshTokenReq
    ): LoginResp {
        val tokenResponse = tokenService.refreshToken(request.refreshToken)

        return LoginResp(
            accessToken = tokenResponse.accessToken,
            refreshToken = tokenResponse.refreshToken ?: "",
            tokenType = tokenResponse.tokenType,
            expiresIn = tokenResponse.expiresIn,
            user = null // Token 刷新不返回用户信息，前端应保持已有用户信息
        )
    }


    /**
     * 获取当前登录用户信息
     *
     * GET /v1/auth/me
     *
     * 返回当前登录用户的详细信息
     *
     * @param authorization Authorization 请求头（Bearer Token）
     * @return 当前用户信息
     */
    @GetMapping("/auth/me")
    @Operation(summary = "获取当前用户", description = "根据 Token 获取当前登录用户信息")
    fun getCurrentUserAuth(
        @Parameter(description = "Bearer Token")
        @RequestHeader("Authorization") authorization: String?
    ): CurrentUserResp {
        // 验证 Authorization 头
        if (authorization.isNullOrBlank() || !authorization.startsWith(BEARER_PREFIX)) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "缺少有效的认证信息")
        }

        // 提取 Token
        val token = authorization.substring(BEARER_PREFIX.length)

        // 获取当前用户信息
        val user = userSessionService.getUserByToken(token)
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "无效的 Token")

        // 超管判定（此前恒 false 的占位）；角色明细由 RBAC 接口提供，本端点只回答平台级
        val membershipInternalId = user["membershipInternalId"]?.toString()?.toLongOrNull()
        val isPlatformAdmin = membershipInternalId != null &&
            permissionContext.isUserSuperAdmin(membershipInternalId.toString())

        return CurrentUserResp(
            id = user["id"]?.toString() ?: "",
            username = user["username"]?.toString() ?: "",
            displayName = user["nickname"]?.toString() ?: user["username"]?.toString() ?: "",
            email = user["email"]?.toString(),
            avatar = user["avatar"]?.toString(),
            roleCode = "",
            roleLevel = 1,
            isPlatformAdmin = isPlatformAdmin,
            tenantId = user["tenantId"]?.toString(),
            tenantCode = user["tenantCode"]?.toString(),
            tenantName = user["tenantName"]?.toString() ?: "",
            spaceId = user["spaceId"]?.toString(),
            spaceName = user["spaceName"]?.toString() ?: "",
            expiresAt = user["expiresAt"]?.toString() ?: ""
        )
    }

    /**
     * 会话内切换企业（integration-scenarios 004）
     *
     * POST /v1/token/switch-tenant
     *
     * 以当前有效 Bearer token 换发目标租户 token：不重输密码、校验目标租户活跃成员关系、
     * 旧 access/refresh 立即失效。校验失败时原 token 保持有效。
     */
    @Operation(
        summary = "切换企业",
        description = "以当前有效 token 换发目标租户的新 token；旧 token 立即失效；无成员关系时原 token 不受影响"
    )
    @PostMapping("/token/switch-tenant")
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.TENANT_SWITCH,
        module = "认证",
        description = "会话内切换企业",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = false,
        recordBody = true,
        sensitiveFields = ["authorization"]
    )
    fun switchTenant(
        @RequestHeader("Authorization") authorization: String?,
        @RequestBody request: SwitchTenantReq
    ): LoginResp {
        if (authorization.isNullOrBlank() || !authorization.startsWith(BEARER_PREFIX)) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "缺少有效的认证信息")
        }
        val result = tenantSwitchService.switchTenant(
            bearerToken = authorization.substring(BEARER_PREFIX.length),
            targetTenantCode = request.targetTenantCode
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "缺少 targetTenantCode")
        )

        // 与登录同形状的响应（user 按目标租户成员装配，前端据此重载数据）
        val m = result.membership
        return LoginResp(
            accessToken = result.token.accessToken,
            refreshToken = result.token.refreshToken ?: "",
            tokenType = result.token.tokenType,
            expiresIn = result.token.expiresIn,
            user = UserInfo(
                userId = m.id?.toString() ?: "",
                username = m.username ?: "",
                nickname = m.displayName,
                email = m.email,
                phone = m.phone,
                avatar = m.avatarUrl,
                tenantId = m.tenantId?.toString(),
                tenantCode = result.tenant.code,
                tenantName = result.tenant.name,
                spaceId = m.spaceId?.toString(),
            )
        )
    }

    @PostMapping("/logout")
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.LOGOUT,
        module = "认证",
        description = "用户登出",
        riskLevel = RiskLevelEnum.LOW,
        recordParams = false
    )
    fun logout(@RequestHeader("Authorization") authorization: String?) {
        // 验证 Authorization 头
        if (authorization.isNullOrBlank() || !authorization.startsWith(BEARER_PREFIX)) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "缺少有效的认证信息")
        }

        // 提取 Token
        val token = authorization.substring(BEARER_PREFIX.length)

        // 撤销 Token
        tokenRevocationService.revokeToken(token)
    }

    /**
     * 强制登出用户的所有设备
     *
     * POST /v1/logout/all
     *
     * 撤销指定用户的所有 Token（管理员功能或用户自行操作）
     *
     * @param userId 用户 ID（可选，不传则登出当前用户）
     * @param authorization Authorization 请求头（Bearer Token）
     * @return 登出结果
     */
    @PostMapping("/logout/all")
    @Operation(summary = "登出所有设备", description = "撤销指定用户的所有 Token（全端踢出：jti 拉黑 + refresh 链断）")
    // 007：全端踢出是高敏感操作，必须留痕
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.FORCE_LOGOUT,
        module = "认证",
        description = "登出所有设备",
        riskLevel = RiskLevelEnum.HIGH,
        recordParams = false,
        recordBody = false
    )
    fun logoutAll(
        @RequestBody request: LogoutAllReq,
        @RequestHeader("Authorization") authorization: String?
    ) {
        // 验证 Authorization 头
        if (authorization.isNullOrBlank() || !authorization.startsWith(BEARER_PREFIX)) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "缺少有效的认证信息")
        }

        val token = authorization.substring(BEARER_PREFIX.length)

        // 越权防护：指定他人 userId 做全端踢出需要超级管理员，否则只能操作本人
        val requestedUserId = request.userId?.takeIf { it.isNotBlank() }
        if (requestedUserId != null) {
            val callerMembershipId = resolveCallerMembershipId(token)
            val isSelf = callerMembershipId != null && requestedUserId == callerMembershipId.toString()
            if (!isSelf && (callerMembershipId == null || !permissionContext.isUserSuperAdmin(callerMembershipId.toString()))) {
                throwError(ErrorCodeEnum.ACCESS_DENIED, "无权登出其他用户的设备")
            }
        }

        // 如果没有指定 userId，则从当前 Token 中获取
        val targetUserId = if (requestedUserId == null) {
            // 先撤销当前 Token 并获取 userId
            val result = tokenRevocationService.revokeToken(token)
            result.userId
        } else {
            requestedUserId
        }

        if (targetUserId.isNullOrBlank()) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "无法识别用户")
        }

        // 撤销该用户的所有 Token
        tokenRevocationService.revokeAllUserTokens(resolveMembershipInternalId(targetUserId))
    }

    // ========== 私有辅助方法 ==========

    /**
     * 登录成功后登记会话（login / select-tenant 共用）。
     *
     * - sessionId 取 JWT 的 jti claim：按设备撤销、会话列表都靠它区分会话；
     * - TTL 锚定 refresh 生命周期量级（sessionTtlSeconds，默认 12h）而非 access TTL——
     *   用户靠 refresh 持续活跃时设备列表不应随 access 一小时即失效；
     * - 会话登记失败不阻断登录（降级为无会话记录）。
     */
    private fun recordLoginSession(loginResp: LoginResp, httpRequest: HttpServletRequest) {
        try {
            val user = loginResp.user ?: return

            val userAgent = httpRequest.getHeader("User-Agent")
            val ipAddress = getClientIp(httpRequest)
            val deviceInfo = DeviceUtils.parseDevice(userAgent)

            val now = System.currentTimeMillis()
            val sessionInfo = SessionInfo(
                deviceType = deviceInfo.deviceType,
                deviceName = deviceInfo.deviceName,
                ipAddress = ipAddress,
                userAgent = userAgent,
                createdAt = now,
                lastActivityAt = now,
                location = null
            )

            val jti = resolveSessionJti(loginResp.accessToken)
            val created = sessionManagementService.createSession(
                userId = resolveMembershipInternalId(user.userId),
                sessionId = jti,
                sessionInfo = sessionInfo,
                ttl = loginSecurityProperties.sessionTtlSeconds,
                maxSessions = DEFAULT_MAX_SESSIONS
            )

            logger.info(
                "登录会话登记: userId={}, sessionId={}, device={}, created={}",
                user.userId, jti, deviceInfo.deviceName, created
            )
        } catch (e: Exception) {
            logger.error("创建登录会话失败: ${e.message}", e)
        }
    }

    /** 从 Bearer JWT 的 jti claim 解析会话 ID（缺失/解析失败退化为 token 尾部片段）。 */
    private fun resolveSessionJti(accessToken: String): String = runCatching {
        com.nimbusds.jwt.JWTParser.parse(accessToken).jwtClaimsSet.getClaim("jti")?.toString()
    }.getOrNull()?.takeIf { it.isNotBlank() } ?: accessToken.takeLast(32)

    /** 从 Bearer JWT 的 user_id claim 解析当前主体 membership 内部 ID（解析失败返回 null）。 */
    private fun resolveCallerMembershipId(token: String): Long? = runCatching {
        com.nimbusds.jwt.JWTParser.parse(token).jwtClaimsSet.getClaim("user_id")?.toString()?.toLongOrNull()
    }.getOrNull()

    /**
     * 获取客户端真实IP。
     *
     * 仅当直连对端（remoteAddr）位于可信代理列表（uiam.security.login.trusted-proxy-ips）
     * 时才采信 X-Forwarded-For 等转发头，否则一律取 remoteAddr——转发头可被客户端任意
     * 伪造，审计与会话记录按伪造 IP 记录会让溯源/风控失效。生产部署在 nginx/网关后时
     * 必须配置该列表。
     */
    private fun getClientIp(request: HttpServletRequest): String {
        val remoteAddr = request.remoteAddr
        val trusted = loginSecurityProperties.trustedProxyIps
        if (trusted.isEmpty() || !trusted.contains(remoteAddr)) {
            return remoteAddr
        }
        val forwarded = listOf(
            "X-Forwarded-For", "Proxy-Client-IP", "WL-Proxy-Client-IP",
            "HTTP_CLIENT_IP", "HTTP_X_FORWARDED_FOR"
        ).firstNotNullOfOrNull {
            request.getHeader(it)?.takeIf { v -> v.isNotBlank() && !v.equals("unknown", ignoreCase = true) }
        } ?: return remoteAddr
        return forwarded.split(",").first().trim()
    }

    private fun resolveMembershipInternalId(identifier: String): Long {
        identifier.toLongOrNull()?.let { return it }

        membershipBaseService.getByUuid(identifier)?.internalId?.let { return it }
        membershipBaseService.getByUsername(identifier)?.internalId?.let { return it }

        throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户标识: $identifier")
    }

    // ========== 响应数据类 ==========

    /**
     * 当前用户信息
     */
    data class CurrentUserResp(
        val id: String,
        val username: String,
        val displayName: String,
        val email: String?,
        val avatar: String?,
        val roleCode: String,
        val roleLevel: Int,
        val isPlatformAdmin: Boolean,
        val tenantId: String?,
        val tenantCode: String?,
        val tenantName: String?,
        val spaceId: String?,
        val spaceName: String?,
        val expiresAt: String
    )

    /**
     * 可用租户列表响应
     */
    data class AvailableTenantsResp(
        val identifier: String,
        val tenants: List<AvailableTenantInfo>,
        val count: Int
    )

    /**
     * 可用租户信息
     */
    data class AvailableTenantInfo(
        val id: String,
        val code: String,
        val name: String,
        val logo: String?
    )

    /**
     * 租户选择登录请求
     *
     * 二选一：selectionToken（免密，多租户登录时下发）或 password（完整重登）
     *
     * wire format 锁定（终审 F-1）：全局 SNAKE_CASE 策略下线上键本就是 snake_case，
     * 显式注解锁死现状（托管登录页 JS 按 snake 键发送），不改变任何线上键名。
     */
    data class SelectTenantLoginReq(
        val identifier: String? = null,
        val password: String? = null,
        @field:JsonProperty("tenant_code")
        val tenantCode: String,
        @field:JsonProperty("space_code")
        val spaceCode: String? = null,
        /** 租户选择临时凭证（多租户登录响应下发的 selectionToken） */
        @field:JsonProperty("selection_token")
        val selectionToken: String? = null
    )

    /**
     * MFA 验证请求
     *
     * wire format 锁定（终审 F-1）：全局 SNAKE_CASE 策略下 mfaToken 线上键本就是
     * mfa_token，显式注解锁死现状（托管登录页 JS 按 snake 键发送）；code 无歧义不注。
     */
    data class MfaVerifyReq(
        /** MFA 临时凭证（从登录响应中获取） */
        @field:JsonProperty("mfa_token")
        val mfaToken: String,
        /** MFA 验证码（6 位数字） */
        val code: String,
    )
}

/**
 * 会话内切换企业请求（integration-scenarios 004）
 */
data class SwitchTenantReq(
    /** 目标租户 code（目标企业集合来自 003 的列表能力） */
    val targetTenantCode: String? = null
)
