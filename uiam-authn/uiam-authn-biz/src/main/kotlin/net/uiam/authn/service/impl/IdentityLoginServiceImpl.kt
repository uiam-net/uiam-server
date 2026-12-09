package net.uiam.authn.service.impl

import net.uiam.authn.domain.event.AccountLockoutEvent
import net.uiam.authn.domain.event.LoginSucceededEvent
import net.uiam.authn.domain.req.IdentityLoginReq
import net.uiam.authn.domain.req.login.RecordLoginAttemptReq
import net.uiam.authn.domain.enums.LoginTypeEnum
import net.uiam.authn.domain.resp.LoginResp
import net.uiam.authn.domain.resp.TenantInfo
import net.uiam.authn.domain.resp.UserInfo
import net.uiam.authn.service.ICaptchaService
import net.uiam.authn.service.IIdentityLoginService
import net.uiam.authn.service.IApplicationService
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.MfaPendingTokenService
import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.core.domain.constant.UiamConstants.CredentialStatus
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.exception.throwError
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.TenantSelectionTokenService
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.authn.service.ITokenService
import net.uiam.core.service.user.ISpaceService
import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import java.time.Duration

/**
 * 身份登录服务实现
 *
 * 基于单层 Membership 模型
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
@Service
class IdentityLoginServiceImpl(
    private val tenantService: ITenantBaseService,
    private val membershipBaseService: IMembershipBaseService,
    private val membershipInternalService: IMembershipInternalService,
    private val credentialService: ICredentialBaseService,
    private val tokenService: ITokenService,
    private val loginAttemptTracker: RedisLoginAttemptTracker,
    private val captchaService: ICaptchaService,
    private val spaceService: ISpaceService,
    private val applicationService: IApplicationService,
    private val mfaService: IMfaService,
    private val mfaPendingTokenService: MfaPendingTokenService,
    private val tenantSelectionTokenService: TenantSelectionTokenService,
    private val membershipRepository: MembershipRepository,
    private val tenantRepository: TenantRepository,
    private val loginAttemptService: ILoginAttemptService,
    private val loginSecurityProperties: LoginSecurityProperties,
    private val stringRedisTemplate: RedisTemplate<String, String>,
    private val eventPublisher: org.springframework.context.ApplicationEventPublisher,
    private val ipBlacklistGuard: net.uiam.authn.security.IpBlacklistGuard,
    private val crossTenantCredentialDiscovery: CrossTenantCredentialDiscovery,
) : IIdentityLoginService {

    private val logger = LoggerFactory.getLogger(IdentityLoginServiceImpl::class.java)

    private fun MembershipResp.isActive(): Boolean = status == 1

    private fun requireMembershipResp(membershipId: Long): MembershipResp {
        return membershipBaseService.getById(membershipId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在: $membershipId")
    }

    @Deprecated(
        "使用 POST /v1/authn/flow-instances 认证流程编排；迁移指引见 docs/deprecations/2026-09-authn-flow-migration.md",
        replaceWith = ReplaceWith("认证流程编排 API")
    )
    override fun login(request: IdentityLoginReq): LoginResp {
        logger.info("身份登录请求: tenantCode={}, identifier={}, tenantContext={}",
            request.tenantCode, request.identifier, RequestContext.getSummary())

        val identifier = request.identifier!!
        val password = request.password!!

        // ip-blacklist-enforcement P6：账密登录入口消费 sys_ip_rules（无租户上下文时仅全局规则）
        ipBlacklistGuard.ensureAllowed(currentClientIp(), currentUserAgent(), RequestContext.getTenantId(), identifier)

        // ============================================================
        // 从 RequestContext 获取租户和空间信息（子域名 / ?tenant_id= / ?space_id= 已设置）
        // ============================================================
        val contextTenantId = RequestContext.getTenantId()
        val contextSpaceId = RequestContext.getSpaceId()
        val tenantCodeParam = request.tenantCode

        if (contextTenantId != null) {
            logger.info("RequestContext 已设置 tenantId={}, spaceId={}, 尝试查找 membership", contextTenantId, contextSpaceId)

            val tenant = tenantService.getById(contextTenantId)
            if (tenant == null || tenant.status != 1) {
                throwError(ErrorCodeEnum.TENANT_DISABLED, "租户不可用")
            }

            // 如果指定了空间，优先在空间内查找 membership
            var membershipEntity = if (contextSpaceId != null) {
                logger.info("空间级别认证: 在空间 {} 内查找 membership", contextSpaceId)
                membershipInternalService.getByIdentifierInSpace(contextTenantId, contextSpaceId, identifier)
            } else {
                null
            }

            // 空间内未找到，或者未指定空间，回退到租户范围查找
            if (membershipEntity == null) {
                logger.info("在租户范围查找 membership: tenantId={}", contextTenantId)
                membershipEntity = membershipInternalService.getByIdentifierInTenant(contextTenantId, identifier)
            }

            if (membershipEntity != null && membershipEntity.isActive()) {
                logger.info("找到 membership: membershipId={}, tenantId={}, spaceId={}, username={}",
                    membershipEntity.id, contextTenantId, membershipEntity.spaceId, membershipEntity.username)

                val membershipId = membershipEntity.id
                    ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
                val membership = requireMembershipResp(membershipId)

                return performLogin(tenant, membership, password, request)
            } else {
                logger.warn("未找到有效的 membership: tenantId={}, spaceId={}, identifier={}", contextTenantId, contextSpaceId, identifier)
            }
        }

        // ============================================================
        // 回退流程：tenantCode 参数指定 → 在该租户内登录；
        // 未指定 → 跨租户候选发现（多租户用户进入选择态，单租户直接登录）
        // ============================================================
        if (!tenantCodeParam.isNullOrBlank()) {
            val tenant = tenantService.getByCode(tenantCodeParam)
            if (tenant != null && tenant.status == 1) {
                val tenantInternalId = tenant.internalId
                    ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $tenantCodeParam")
                val membershipEntity = membershipInternalService.getByIdentifierInTenant(tenantInternalId, identifier)

                if (membershipEntity != null && membershipEntity.isActive()) {
                    logger.info("通过 tenantCode 在租户内找到 membership: membershipId={}, tenantId={}",
                        membershipEntity.id, tenantInternalId)

                    val membershipId = membershipEntity.id
                        ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
                    val membership = requireMembershipResp(membershipId)

                    return performLogin(tenant, membership, password, request)
                }
            } else {
                throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在或已被禁用: $tenantCodeParam")
            }
        }

        return loginAcrossTenants(identifier, password, request)
    }

    /**
     * 跨租户候选发现登录（请求未携带任何租户标识时）。
     *
     * 逐候选租户验证密码：候选集合只保留"凭据验证通过"的租户——
     * 免密选择（selectionToken）绝不能跨越凭据边界。
     * - 0 个验证通过 → 记失败 + INVALID_CREDENTIALS；
     * - 1 个 → 直接登录该租户（单租户用户不出现选择页）；
     * - ≥2 个 → requiresTenantSelection + selectionToken（5min 一次性，绑定 identifier）。
     */
    private fun loginAcrossTenants(identifier: String, password: String, request: IdentityLoginReq): LoginResp {
        // 防爆破：与单租户登录共享同一把 Redis 锁
        if (loginAttemptTracker.isLocked(identifier)) {
            // 072：结构化锁定异常——AccountLockedException 携带 remainingLockTimeSeconds，
            // message 直接给出剩余秒数（console 可展示倒计时）
            throw net.uiam.core.exception.AccountLockedException(
                loginAttemptTracker.getRemainingLockTime(identifier)
            )
        }

        // 候选发现 + 批量验密委托 CrossTenantCredentialDiscovery（Task 8 抽取，供登录引擎 IDENTIFICATION stage 复用）
        val discovery = crossTenantCredentialDiscovery.discover(identifier, password)

        if (!discovery.foundAnyMembership) {
            // 统一凭据错误文案并计入防爆破：此前"账号不存在"与"密码错误"可区分，
            // 构成账号枚举 oracle，且不计失败次数可被无限探测
            onLoginFailure(identifier, tenantInternalId = null, failureReason = "账号不存在")
            throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "用户名或密码错误")
        }

        val verified = discovery.verified

        return when {
            verified.isEmpty() -> {
                onLoginFailure(identifier, tenantInternalId = null, failureReason = "密码不匹配")
                throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "用户名或密码错误")
            }

            verified.size == 1 -> {
                val (tenant, membership) = verified.single()
                loginAttemptTracker.loginSucceeded(identifier)
                recordLoginAttempt(identifier, tenant.internalId, success = true)
                logger.info("跨租户发现唯一凭据匹配租户: tenantCode={}, membershipId={}", tenant.code, membership.id)
                performLogin(tenant, requireMembershipResp(membership.id!!), password, request, passwordVerified = true)
            }

            else -> {
                loginAttemptTracker.loginSucceeded(identifier)
                recordLoginAttempt(identifier, null, success = true)
                val tenantInfos = verified.map { (tenant, _) ->
                    TenantInfo(
                        id = tenant.id ?: "",
                        code = tenant.code ?: "",
                        name = tenant.name ?: "",
                        logo = null
                    )
                }
                val selectionToken = tenantSelectionTokenService.createSelectionToken(
                    identifier = identifier,
                    verifiedTenantCodes = verified.map { it.first.code ?: "" }.filter { it.isNotBlank() }
                )
                logger.info("跨租户发现多个凭据匹配租户，进入选择态: identifier={}, tenants={}",
                    identifier, tenantInfos.map { it.code })
                LoginResp(
                    requiresTenantSelection = true,
                    availableTenants = tenantInfos,
                    selectionToken = selectionToken
                )
            }
        }
    }

    @Deprecated(
        "使用 POST /v1/authn/flow-instances 认证流程编排；迁移指引见 docs/deprecations/2026-09-authn-flow-migration.md",
        replaceWith = ReplaceWith("认证流程编排 API")
    )
    override fun loginWithTenant(
        request: IdentityLoginReq,
        tenantCode: String,
        spaceCode: String?
    ): LoginResp {
        logger.info("租户选择登录: identifier={}, tenantCode={}, spaceCode={}",
            request.identifier, tenantCode, spaceCode)

        val identifier = request.identifier!!
        val password = request.password!!

        val tenant = tenantService.getByCode(tenantCode)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: ${tenantCode}")

        if (tenant.status != 1) {
            throwError(ErrorCodeEnum.TENANT_DISABLED, "租户已被禁用")
        }

        val tenantInternalId = tenant.internalId
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $tenantCode")

        // ip-blacklist-enforcement P6：租户已解析，租户规则 + 全局规则生效
        ipBlacklistGuard.ensureAllowed(currentClientIp(), currentUserAgent(), tenantInternalId, identifier)

        val membershipEntity = membershipInternalService.getByIdentifierInTenant(tenantInternalId, identifier)
        if (membershipEntity == null) {
            // 统一凭据错误文案并计入防爆破：此前在密码验证前返回"该账号尚未加入该租户"，
            // 未持有效口令即可探测账号是否属于某租户（枚举 oracle）
            onLoginFailure(identifier, tenantInternalId, failureReason = "账号不存在")
            throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "用户名或密码错误")
        }

        if (!membershipEntity.isActive()) {
            // 禁用账号的区分性提示保留（对被禁用户的引导价值 > 状态泄露代价）
            throwError(ErrorCodeEnum.ACCOUNT_DISABLED, "账号已被禁用")
        }

        val membershipId = membershipEntity.id
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
        val membership = requireMembershipResp(membershipId)

        // 先验证密码并签发（锁定检查/MFA 在 performLogin 内生效）；
        // 空间归属等区分性校验挪到凭据验证之后，避免未持口令即可探测空间成员关系
        val loginResp = performLogin(tenant, membership, password, request)

        val targetSpaceId = resolveTargetSpaceId(tenantInternalId, spaceCode, membership)

        return if (targetSpaceId != null) {
            loginResp.copy(
                user = loginResp.user?.copy(
                    spaceId = targetSpaceId
                )
            )
        } else {
            loginResp
        }
    }

    // loginWithTenant 已随 /v1/login 系列废弃；本方法（无端点承载）内部委托它属
    // 历史兼容实现，压掉 deprecation 提醒，行为不变
    @Suppress("DEPRECATION")
    override fun loginWithSpace(
        request: IdentityLoginReq,
        tenantCode: String,
        spaceCode: String
    ): LoginResp {
        return loginWithTenant(request, tenantCode, spaceCode)
    }

    @Deprecated(
        "使用 POST /v1/authn/flow-instances 认证流程编排；迁移指引见 docs/deprecations/2026-09-authn-flow-migration.md",
        replaceWith = ReplaceWith("认证流程编排 API")
    )
    override fun loginWithSelectionToken(
        selectionToken: String,
        identifier: String,
        tenantCode: String,
        spaceCode: String?
    ): LoginResp {
        logger.info("selectionToken 租户选择登录: identifier={}, tenantCode={}", identifier, tenantCode)

        // 一次性消费 + 标识符绑定校验；候选集合外的租户被拒
        val candidates = tenantSelectionTokenService.consumeSelectionToken(selectionToken, identifier)
            ?: throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "租户选择凭证无效、已过期或与登录标识符不匹配")
        throwError(tenantCode !in candidates, ErrorCodeEnum.ACCESS_DENIED, "所选租户不在候选集合内")

        val tenant = tenantService.getByCode(tenantCode)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $tenantCode")
        if (tenant.status != 1) {
            throwError(ErrorCodeEnum.TENANT_DISABLED, "租户已被禁用")
        }
        val tenantInternalId = tenant.internalId
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $tenantCode")

        val membershipEntity = membershipInternalService.getByIdentifierInTenant(tenantInternalId, identifier)
            ?: throwError(ErrorCodeEnum.LOGIN_FAILED, "该账号尚未加入该租户")
        if (!membershipEntity.isActive()) {
            throwError(ErrorCodeEnum.ACCOUNT_DISABLED, "账号已被禁用")
        }
        val membership = requireMembershipResp(
            membershipEntity.id ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
        )

        val targetSpaceId = resolveTargetSpaceId(tenantInternalId, spaceCode, membership)

        // 密码在 selectionToken 签发前已对该租户验证通过，此处免密；锁检查与 MFA 仍生效
        val loginResp = performLogin(
            tenant,
            membership,
            password = "",
            request = IdentityLoginReq(identifier = identifier, password = null),
            passwordVerified = true
        )

        return if (targetSpaceId != null) {
            loginResp.copy(user = loginResp.user?.copy(spaceId = targetSpaceId))
        } else {
            loginResp
        }
    }

    /** 选择登录时的目标空间解析与成员归属校验（loginWithTenant / loginWithSelectionToken 共用）。 */
    private fun resolveTargetSpaceId(
        tenantInternalId: Long,
        spaceCode: String?,
        membership: MembershipResp
    ): String? {
        if (spaceCode.isNullOrBlank()) return membership.spaceId
        val space = spaceService.getByCode(tenantInternalId, spaceCode)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "空间不存在: $spaceCode")
        if (space.status != 1) {
            throwError(ErrorCodeEnum.TENANT_DISABLED, "空间已被禁用")
        }
        if (membership.spaceId != space.id) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "您不是该空间的成员")
        }
        return space.id
    }

    override fun getAvailableTenants(identifier: String): List<TenantInfo> {
        if (identifier.isBlank()) {
            return emptyList()
        }

        // 枚举面收敛：本端点无鉴权即返回"标识符属于哪些租户"，按 identifier 限流
        // 防批量探测（阈值复用 ipRateLimitPerMinute）
        val probeKey = "probe:available-tenants:$identifier"
        val hits = stringRedisTemplate.opsForValue().increment(probeKey) ?: 1L
        if (hits == 1L) {
            stringRedisTemplate.expire(probeKey, Duration.ofMinutes(1))
        }
        throwError(
            should = hits > loginSecurityProperties.ipRateLimitPerMinute,
            errorCode = ErrorCodeEnum.RATE_LIMIT_EXCEEDED,
            "查询过于频繁，请稍后再试"
        )

        // 1. 按 email/phone 跨租户查所有 membership（Repository 已实现 runWithoutTenantFilter）
        val byEmail = membershipRepository.listMembershipsByEmail(identifier)
        val byPhone = membershipRepository.listMembershipsByPhone(identifier)
        val memberships = (byEmail + byPhone).distinctBy { it.id }

        if (memberships.isEmpty()) {
            return emptyList()
        }

        // 2. 对每个 membership 关联 tenant，只保留 active + 未过期的
        val tenants = memberships.mapNotNull { membership ->
            val tenantId = membership.tenantId ?: return@mapNotNull null
            // membership 必须是 active（1=正常）
            if (membership.status != 1) return@mapNotNull null

            val tenant = tenantRepository.findTenantById(tenantId) ?: return@mapNotNull null
            // tenant 必须启用
            if (tenant.status != 1) return@mapNotNull null
            // 未过期
            val expireTime = tenant.expireTime
            if (expireTime != null && expireTime.isBefore(java.time.OffsetDateTime.now())) {
                return@mapNotNull null
            }

            TenantInfo(
                id = tenant.uuid ?: tenantId.toString(),
                code = tenant.code ?: "",
                name = tenant.name ?: "",
                logo = null  // tenant 表当前无 logo 字段，保留接口字段以备未来扩展
            )
        }

        // 3. 去重（同一 tenant 多个 membership 只显示一次）
        return tenants.distinctBy { it.id }
    }

    // ================================ 私有方法 ================================

    /**
     * 密码登录失败收口：Redis 计数 + 尝试落库 + 锁定阈值命中时发布账户锁定事件
     * （risk-alert-investigation P4：audit 侧监听落 brute_force 告警；
     * 锁定后 isLocked 短路不再进入 loginFailed，天然每次锁定窗口最多告警一次）。
     */
    private fun onLoginFailure(identifier: String, tenantInternalId: Long?, failureReason: String) {
        val count = loginAttemptTracker.loginFailed(identifier)
        recordLoginAttempt(identifier, tenantInternalId, success = false, failureReason = failureReason)
        if (loginSecurityProperties.enableMaxAttempts && count >= loginSecurityProperties.maxAttempts) {
            runCatching {
                eventPublisher.publishEvent(
                    AccountLockoutEvent(
                        identifier = identifier,
                        tenantId = tenantInternalId,
                        clientIp = currentClientIp(),
                        userAgent = currentUserAgent(),
                        failureCount = count,
                        failureReason = failureReason
                    )
                )
            }.onFailure { logger.warn("发布账户锁定事件失败: {}", it.message) }
        }
    }

    private fun currentClientIp(): String? =
        (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request?.remoteAddr

    private fun currentUserAgent(): String? =
        (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request?.getHeader("User-Agent")

    /**
     * 登录尝试落库（security_login_attempts，登录历史 UI 与验证码阈值的数据源）。
     * 此前仅扫码登录写入，账密登录的成败不留痕。审计失败不影响主流程。
     */
    private fun recordLoginAttempt(
        identifier: String,
        tenantInternalId: Long?,
        success: Boolean,
        failureReason: String? = null
    ) {
        runCatching {
            val httpRequest = (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request
            loginAttemptService.recordAttempt(
                RecordLoginAttemptReq(
                    tenantId = tenantInternalId,
                    username = identifier,
                    loginType = LoginTypeEnum.PASSWORD,
                    success = success,
                    failureReason = failureReason,
                    ipAddress = httpRequest?.remoteAddr,
                    userAgent = httpRequest?.getHeader("User-Agent")
                )
            )
        }.onFailure { logger.warn("记录登录尝试失败: {}", it.message) }
    }

    /**
     * 执行登录（验证密码 + 生成 Token）
     *
     * @param passwordVerified 密码已在调用方验证通过（如跨租户发现阶段逐租户验过、
     *        或 selectionToken 免密路径），跳过二次验证；锁检查与 MFA 检查仍然生效
     */
    private fun performLogin(
        tenant: net.uiam.core.domain.resp.TenantResp,
        membership: MembershipResp,
        password: String,
        request: IdentityLoginReq,
        passwordVerified: Boolean = false
    ): LoginResp {
        logger.info("开始执行登录: tenantId={}, membershipId={}",
            tenant.id, membership.id)

        // 0. 检查账号是否已被锁定
        val lockKey = request.identifier ?: ""
        if (loginAttemptTracker.isLocked(lockKey)) {
            // 072：结构化锁定异常——AccountLockedException 携带 remainingLockTimeSeconds，
            // message 直接给出剩余秒数（console 可展示倒计时）
            throw net.uiam.core.exception.AccountLockedException(
                loginAttemptTracker.getRemainingLockTime(lockKey)
            )
        }

        // 1. 验证密码 — 基于 membershipId
        if (!passwordVerified) {
            val membershipId = membership.internalId
            var verified = false
            if (membershipId != null) {
                verified = credentialService.verifyPasswordForMembership(membershipId, password)
            }

            if (!verified) {
                onLoginFailure(
                    request.identifier ?: "",
                    tenant.internalId,
                    failureReason = "密码不匹配"
                )
                throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "用户名或密码错误")
            }
        }

        // 登录成功，清除失败记录
        loginAttemptTracker.loginSucceeded(request.identifier ?: "")
        if (!passwordVerified) {
            recordLoginAttempt(request.identifier ?: "", tenant.internalId, success = true)
        }

        // login-anomaly P11：发布登录成功事件，audit 侧做位置异常检测（监听器 runCatching，不影响登录主流程）
        eventPublisher.publishEvent(
            LoginSucceededEvent(
                identifier = request.identifier ?: "",
                username = membership.username,
                tenantId = tenant.internalId,
                identityId = membership.internalId,
                clientIp = currentClientIp(),
                userAgent = currentUserAgent()
            )
        )

        // 1.5 检查是否启用了 MFA（密码验证通过后、签发 Token 前）
        val membershipId = membership.internalId
        if (membershipId != null && mfaService.isMfaEnabled(membershipId)) {
            logger.info("用户启用了 MFA，需要二次验证: membershipId={}", membershipId)
            val mfaToken = mfaPendingTokenService.createPendingToken(
                userId = membershipId,
                username = membership.username ?: "",
                tenantCode = tenant.code,
                tenantId = tenant.internalId,
                tenantName = tenant.name,
                spaceId = membership.internalSpaceId,
            )
            return LoginResp(
                requiresMfa = true,
                mfaToken = mfaToken,
                user = UserInfo(
                    userId = membership.id ?: membershipId.toString(),
                    username = membership.username ?: "",
                    nickname = membership.displayName,
                    email = membership.email,
                    phone = membership.phone,
                    avatar = membership.avatarUrl,
                    tenantId = tenant.id,
                    tenantCode = tenant.code,
                    tenantName = tenant.name,
                    spaceId = membership.spaceId
                ),
            )
        }

        // 2. 生成 Token
        val loginClientId = "${tenant.code ?: "system"}-login-client"
        val internalMembershipId = membership.internalId
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
        val tokenResp = tokenService.generateToken(
            userId = internalMembershipId,
            username = membership.username ?: "",
            tenantCode = tenant.code,
            tenantId = tenant.internalId,
            tenantName = tenant.name,
            clientId = loginClientId,
            // identity_uuid 锚点：MembershipResp.identityId 即 identity 的 uuid
            // （MembershipBaseServiceImpl.toResp: resolveIdentityUuid → IdentityEntity.uuid），非内部雪花 Long
            extraClaims = buildMap {
                membership.identityId?.takeIf { it.isNotBlank() }?.let { put("identity_uuid", it) }
            }
        )

        logger.info("登录成功: userId={}, username={}, tenantId={}",
            membership.id, membership.username, tenant.id)

        // 3. 构建响应
        val user = UserInfo(
            userId = membership.id ?: "",
            username = membership.username ?: "",
            nickname = membership.displayName,
            email = membership.email,
            phone = membership.phone,
            avatar = membership.avatarUrl,
            tenantId = tenant.id,
            tenantCode = tenant.code,
            tenantName = tenant.name,
            spaceId = membership.spaceId
        )

        return LoginResp(
            accessToken = tokenResp.accessToken,
            refreshToken = tokenResp.refreshToken ?: "",
            tokenType = tokenResp.tokenType,
            expiresIn = tokenResp.expiresIn,
            user = user,
            requiresTenantSelection = false,
            availableTenants = null
        )
    }
}
