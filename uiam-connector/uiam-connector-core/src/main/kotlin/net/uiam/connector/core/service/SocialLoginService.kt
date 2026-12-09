package net.uiam.connector.core.service

import net.uiam.authn.domain.enums.LoginTypeEnum
import net.uiam.authn.domain.event.LoginSucceededEvent
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.connector.core.api.LoginMode
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.connector.core.domain.entity.SocialIdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.Feature
import net.uiam.core.exception.throwError
import tools.jackson.databind.DeserializationFeature
import tools.jackson.databind.json.JsonMapper
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.context.ApplicationEventPublisher
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import java.time.Duration
import java.util.UUID

/**
 * 社交登录授权信息
 */
data class AuthorizationInfo(
    val authUrl: String,
    val state: String,
    val mode: LoginMode,
    val sdkUrl: String?,
    val params: Map<String, String>,
)

/**
 * 社交登录结果：identity 必有；membership/token 视租户内成员关系与 JIT 开关而定。
 * token 为 null = 该用户在此租户无身份（资源方侧据此走注册引导或报错）。
 */
data class SocialLoginOutcome(
    val identity: SocialIdentityEntity,
    val membership: MembershipEntity?,
    val token: AuthTokenResp?,
    val socialUser: SocialUserInfo,
)

/**
 * 身份解析分型（task-8 R1 修复 I1）：供事件通道按真实解析结果发布语义正确的
 * identity.* webhook——EXISTING→identity.recognized、MERGED→identity.linked、
 * CREATED→identity.created。判别依据是管道真实执行路径，不是入参形状
 * （"带 unionid 且 openid miss"可能是补录 MERGED，也可能是 JIT 新建 CREATED）。
 */
enum class IdentityResolution {
    /** (connectorType, openid) 精确命中的既有绑定 */
    EXISTING,

    /** openid miss + unionid 租户内唯一命中，向既有身份补录的新绑定 */
    MERGED,

    /** 完全 miss，JIT 自动新建的身份 */
    CREATED,
}

/**
 * 身份解析管道结果：实体 + 真实执行路径分型。
 */
data class IdentityResolutionResult(
    val identity: SocialIdentityEntity,
    val outcome: IdentityResolution,
)

/**
 * 社交登录服务
 *
 * 协调 Connector 配置和社交身份，提供完整的社交登录流程。
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
@Service
open class SocialLoginService {

    private val logger = LoggerFactory.getLogger(SocialLoginService::class.java)

    @Autowired
    lateinit var configService: ConnectorConfigService

    @Autowired
    lateinit var identityService: SocialIdentityService

    @Autowired
    lateinit var redisTemplate: RedisTemplate<String, Any>

    // 016：JIT 自动建户（默认关闭——保持"先建号后绑定"的既有语义；资源方侧开启）
    @org.springframework.beans.factory.annotation.Value("\${uiam.connector.jit-provisioning.enabled:false}")
    var jitProvisioningEnabled: Boolean = false

    @Autowired(required = false)
    var membershipInternalService: net.uiam.core.service.identity.IMembershipInternalService? = null

    @Autowired(required = false)
    var spaceService: net.uiam.core.service.user.ISpaceService? = null

    @Autowired
    lateinit var tokenIssuer: SocialTokenService

    @Autowired
    lateinit var eventPublisher: ApplicationEventPublisher

    // D1：unionid 解析的租户边界——登录空间 → 归属租户（与 SocialTokenService 同款直查）
    @Autowired
    lateinit var spaceRepository: net.uiam.core.repository.SpaceRepository

    // P2-4 语义：ciam 微信首登开户受空间级 SELF_REGISTRATION 特性开关控制
    @Autowired(required = false)
    var spaceFeatureService: net.uiam.core.service.space.ISpaceFeatureService? = null

    /**
     * Redis `oauth:state:{state}` 持久化元数据（S1 静态回调上下文）
     */
    data class OAuthStateMetadata(
        val connectorType: String = "",
        val spaceId: Long = 0L,
        val redirectUri: String = "",
        val flowToken: String? = null,
    )

    private val stateMapper = JsonMapper.builder()
        .findAndAddModules()
        .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
        .build()

    companion object {
        private const val OAUTH_STATE_KEY_PREFIX = "oauth:state:"
        private const val STATE_TTL_MINUTES = 5L
    }

    /**
     * 获取社交登录完整授权信息（含内嵌二维码参数与 S1 state 元数据）
     */
    open fun getAuthorizationInfo(
        spaceId: Long,
        connectorType: String,
        redirectUri: String,
        flowToken: String? = null,
    ): AuthorizationInfo {
        validateRedirectUri(redirectUri)

        val (entity, provider) = configService.getEnabledConfigOrThrow(spaceId, connectorType)
        val config = configService.parseConfig(entity, provider)
        val state = UUID.randomUUID().toString().replace("-", "")
        val authUrl = provider.getAuthorizationUrl(config, redirectUri, state)

        // 将 state 元数据存入 Redis，用于回调时校验（防 CSRF）并恢复 spaceId / redirectUri / flowToken
        saveStateToRedis(state, connectorType, spaceId, redirectUri, flowToken)

        return AuthorizationInfo(
            authUrl = authUrl,
            state = state,
            mode = provider.getLoginMode(),
            sdkUrl = provider.getEmbeddedSdkUrl(),
            params = provider.getEmbeddedLoginParams(config),
        )
    }

    /**
     * 获取社交登录授权 URL
     *
     * @return 授权 URL 和 state 参数
     */
    open fun getAuthorizationUrl(spaceId: Long, connectorType: String, redirectUri: String): Pair<String, String> {
        validateRedirectUri(redirectUri)

        val (entity, provider) = configService.getEnabledConfigOrThrow(spaceId, connectorType)
        val config = configService.parseConfig(entity, provider)
        val state = UUID.randomUUID().toString().replace("-", "")
        val authUrl = provider.getAuthorizationUrl(config, redirectUri, state)

        // 将 state 元数据存入 Redis
        saveStateToRedis(state, connectorType, spaceId, redirectUri, null)

        return authUrl to state
    }

    /**
     * 处理 OAuth 回调，返回登录结果（identity + 租户内 membership + token）
     */
    @Transactional
    open fun handleCallback(spaceId: Long, connectorType: String, code: String, redirectUri: String, state: String): SocialLoginOutcome {
        // 校验 state 参数（防 CSRF）
        val metadata = consumeAndValidateState(state, connectorType, spaceId)
        val effectiveRedirectUri = redirectUri.ifBlank { metadata.redirectUri }
        return executeCallback(spaceId, connectorType, code, effectiveRedirectUri)
    }

    /**
     * S1 静态回调入口：由 Redis `oauth:state:{state}` 恢复 spaceId / redirectUri / flowToken，
     * 不要求回调 URL 携带 `space_id` 或 `flow_token` 查询参数。
     */
    @Transactional
    open fun handleCallbackByState(
        state: String,
        connectorType: String,
        code: String,
        fallbackSpaceId: Long? = null,
    ): Pair<SocialLoginOutcome, String?> {
        val metadata = consumeAndValidateState(state, connectorType, fallbackSpaceId)
        val outcome = executeCallback(metadata.spaceId, connectorType, code, metadata.redirectUri)
        return outcome to metadata.flowToken?.takeIf { it.isNotBlank() }
    }

    private fun executeCallback(
        spaceId: Long,
        connectorType: String,
        code: String,
        redirectUri: String,
    ): SocialLoginOutcome {
        val (entity, provider) = configService.getEnabledConfigOrThrow(spaceId, connectorType)
        val config = configService.parseConfig(entity, provider)

        val tokenResult = provider.exchangeToken(config, code, redirectUri)
        logger.info("Exchange token success: connector={}, openId={}", connectorType, tokenResult.openId)

        val socialUser = provider.getUserInfo(config, tokenResult)
        logger.info("Get social user: connector={}, providerUserId={}", connectorType, socialUser.providerUserId)

        val identity = resolveOrProvisionIdentity(spaceId, connectorType, socialUser).identity

        logger.info("Social login success: connector={}, identityId={}", connectorType, identity.userId)
        return completeLogin(spaceId, connectorType, socialUser, identity)
    }

    /**
     * code2session 登录（P1-1 小程序）：jsCode → openid/unionid → 身份解析（含 unionid 合并）
     * → 租户内 membership（JIT 开启且 SELF_REGISTRATION 放行时自动开户）→ JWT。
     * 无浏览器跳转，state/redirectUri 模型不适用；jsCode 本身一次性，微信侧防重放。
     */
    @Transactional
    open fun handleCodeLogin(spaceId: Long, connectorType: String, jsCode: String): SocialLoginOutcome {
        val (entity, provider) = configService.getEnabledConfigOrThrow(spaceId, connectorType)
        val config = configService.parseConfig(entity, provider)

        val socialUser = provider.code2session(config, jsCode)
            ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "连接器 $connectorType 不支持 code2session 登录")

        val identity = resolveOrProvisionIdentity(spaceId, connectorType, socialUser).identity

        return completeLogin(spaceId, connectorType, socialUser, identity)
    }

    /**
     * 身份解析 + JIT 开户公共管道（task-8：供登录流与 weoa 公众号事件接入复用）。
     *
     * 1. 按 (connectorType, openid) 精确命中 → [IdentityResolution.EXISTING]；
     * 2. miss 且携带 unionid → 登录租户内 unionid 合并补录 → [IdentityResolution.MERGED]；
     * 3. 完全 miss：JIT 开启时自动建户并绑定（[jitProvisionAndBind]）→
     *    [IdentityResolution.CREATED]；否则抛 SOCIAL_IDENTITY_NOT_FOUND
     *    （登录流语义：引导先绑定后再登录；事件通道调用方需自行容忍该异常——
     *    对微信恒返 success，重试无意义）。
     *
     * 返回结果对象（而非裸实体）：事件通道按 [IdentityResolutionResult.outcome]
     * 分型发布 webhook，避免"unionid 无命中却误报 linked"（R1 修复 I1）。
     */
    open fun resolveOrProvisionIdentity(
        spaceId: Long,
        connectorType: String,
        socialUser: SocialUserInfo,
    ): IdentityResolutionResult =
        resolveIdentity(loginTenantId(spaceId), connectorType, socialUser)
            ?: IdentityResolutionResult(
                if (jitProvisioningEnabled) {
                    jitProvisionAndBind(spaceId, connectorType, socialUser)
                } else {
                    throwError(
                        ErrorCodeEnum.SOCIAL_IDENTITY_NOT_FOUND,
                        "No UIAM account bound. Please login with username/password first and bind it."
                    )
                },
                IdentityResolution.CREATED,
            )

    /**
     * 身份解析后的收尾：确保租户内 membership（JIT + SELF_REGISTRATION 双门控）并装配 token。
     * 首登无绑定时走 jitProvisionAndBind（createWithProfile，getOrCreate identity）；
     * 绑定已存在但本租户无 membership 时 createWithIdentity（复用 identity——
     * “一个 unionid = 一个 identity + N 条 ciam membership”）。
     */
    private fun completeLogin(
        spaceId: Long,
        connectorType: String,
        socialUser: SocialUserInfo,
        identity: SocialIdentityEntity,
    ): SocialLoginOutcome {
        var session = tokenIssuer.resolveSession(spaceId, identity.userId!!)

        if (session.membership == null && jitProvisioningEnabled) {
            spaceFeatureService?.assertFeatureEnabled(spaceId, Feature.SELF_REGISTRATION)
            val internal = membershipInternalService
                ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "JIT 建户服务未装配")
            val tenantId = session.space.tenantId
                ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "空间不可解析到租户，无法 JIT 建户: $spaceId")
            val username = socialUser.phone?.takeIf { it.isNotBlank() }
                ?: "${connectorType}-${socialUser.providerUserId}"
            val memberType = if (session.space.mode.equals("eiam", ignoreCase = true)) "staff" else "member"
            internal.createWithIdentity(
                tenantId = tenantId,
                spaceId = spaceId,
                username = username,
                identityId = identity.userId!!,
                memberType = memberType,
                externalId = socialUser.providerUserId,
            )
            session = tokenIssuer.resolveSession(spaceId, identity.userId!!)
        }

        val token = session.membership?.let { membership ->
            session.tenant?.let { tenant ->
                identity.uuid?.let { identityUuid ->
                    tokenIssuer.issue(session.space, tenant, membership, identityUuid, socialUser)
                }
            }
        }

        // 社交登录补盲：发布与账密登录同款 LoginSucceededEvent，audit 侧风险评分/
        // 位置异常检测才能覆盖社交流量（此前社交登录不进事件流，风控不可见）。
        // 仅在租户内 membership 存在（真实登录成功、有 token 语义）时发布；
        // 发布失败不影响登录主流程。
        session.membership?.let { membership ->
            runCatching {
                eventPublisher.publishEvent(
                    LoginSucceededEvent(
                        identifier = "$connectorType:${socialUser.providerUserId}",
                        username = membership.username,
                        tenantId = session.space.tenantId,
                        identityId = membership.id,
                        clientIp = currentClientIp(),
                        userAgent = currentUserAgent(),
                        loginType = LoginTypeEnum.SOCIAL,
                        provider = connectorType,
                    )
                )
            }.onFailure { logger.warn("发布社交登录成功事件失败: {}", it.message) }
        }

        return SocialLoginOutcome(
            identity = identity,
            membership = session.membership,
            token = token,
            socialUser = socialUser,
        )
    }

    /** 登录空间的归属租户（unionid 解析的租户边界，D1） */
    private fun loginTenantId(spaceId: Long): Long =
        spaceRepository.findSpaceById(spaceId)?.tenantId
            ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "空间不可解析到租户，无法解析社交身份: $spaceId")

    /**
     * 解析社交身份（P1-2 unionid 合并 + D1 租户边界），带真实路径分型：
     * 1. 先按 (connector_type, provider_user_id) 精确命中 → [IdentityResolution.EXISTING]；
     * 2. miss 且携带 unionid → 在登录租户内按 unionid 找既有绑定：唯一 identity →
     *    在该 identity 下补录新 (connector_type, openid) 绑定（同一人多应用合并）→
     *    [IdentityResolution.MERGED]；租户内多个不同 identity → 数据冲突，报错交人工；
     *    跨租户绑定不可见（不同微信主体 unionid 天然不同串，租户过滤兜底主体误配/串用）；
     * 3. 完全 miss → null（调用方决定 JIT 建户或报错）。
     */
    protected open fun resolveIdentity(tenantId: Long, connectorType: String, socialUser: SocialUserInfo): IdentityResolutionResult? {
        identityService.findByProviderUserId(connectorType, socialUser.providerUserId)?.let {
            return IdentityResolutionResult(it, IdentityResolution.EXISTING)
        }

        val unionId = socialUser.unionId?.takeIf { it.isNotBlank() } ?: return null
        val byUnion = identityService.findByUnionId(unionId, tenantId)
        val identityIds = byUnion.mapNotNull { it.userId }.distinct()

        return when {
            identityIds.isEmpty() -> null
            identityIds.size == 1 -> IdentityResolutionResult(
                identityService.bind(identityIds.single(), connectorType, socialUser),
                IdentityResolution.MERGED,
            )
            else -> throwError(
                ErrorCodeEnum.VALIDATION_ERROR,
                "unionid=%s 命中 %d 个不同身份，数据冲突，需人工处理", unionId, identityIds.size
            )
        }
    }

    /**
     * 处理社交账号绑定
     */
    @Transactional
    open fun handleBind(
        spaceId: Long, userId: Long, connectorType: String,
        code: String, redirectUri: String, state: String
    ): SocialIdentityEntity {
        // 校验 state 参数（防 CSRF）
        validateState(state, connectorType, spaceId)

        val (entity, provider) = configService.getEnabledConfigOrThrow(spaceId, connectorType)
        val config = configService.parseConfig(entity, provider)

        val tokenResult = provider.exchangeToken(config, code, redirectUri)
        val socialUser = provider.getUserInfo(config, tokenResult)

        return identityService.bind(userId, connectorType, socialUser)
    }

    /**
     * JIT 自动建户并绑定（integration-scenarios 016）：
     * 企微通讯录即事实源，员工第一次扫码即有账号。username 取手机号（014 登录标识契约），
     * 缺失回退 "{connectorType}-{providerUserId}"；external_id 落 providerUserId
     * （013 唯一键，批量绑定/对账锚点）。仅当空间可解析到租户时可用。
     */
    @Transactional
    protected open fun jitProvisionAndBind(
        spaceId: Long,
        connectorType: String,
        socialUser: net.uiam.connector.core.api.SocialUserInfo
    ): SocialIdentityEntity {
        val internal = membershipInternalService
            ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "JIT 建户服务未装配")
        val space = spaceService?.getById(spaceId)
        val tenantId = space?.internalTenantId
            ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "空间不可解析到租户，无法 JIT 建户: $spaceId")

        val username = socialUser.phone?.takeIf { it.isNotBlank() }
            ?: "${connectorType}-${socialUser.providerUserId}"
        val membership = internal.createWithProfile(
            tenantId = tenantId,
            spaceId = spaceId,
            username = username,
            phone = socialUser.phone,
            displayName = socialUser.nickname,
            externalId = socialUser.providerUserId
        )
        // 绑定目标必须是 identity id（与 /bind 端点、resolveIdentityUuid 口径一致），
        // membership.id 只是成员关系主键
        val identity = identityService.bind(membership.identityId!!, connectorType, socialUser)
        logger.info(
            "JIT provisioned: connector={}, providerUserId={}, identityId={}",
            connectorType, socialUser.providerUserId, membership.identityId,
        )
        return identity
    }

    // ================================ 私有方法 ================================

    /** 登录来源 IP（IdentityLoginServiceImpl 同款 RequestContextHolder 取法） */
    private fun currentClientIp(): String? =
        (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request?.remoteAddr

    /** 登录来源 User-Agent（同款取法，可能为 null） */
    private fun currentUserAgent(): String? =
        (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request?.getHeader("User-Agent")

    /**
     * 将 OAuth state 元数据存入 Redis（S1 JSON 格式）
     */
    private fun saveStateToRedis(
        state: String,
        connectorType: String,
        spaceId: Long,
        redirectUri: String,
        flowToken: String?,
    ) {
        val key = "${OAUTH_STATE_KEY_PREFIX}$state"
        val metadata = OAuthStateMetadata(
            connectorType = connectorType,
            spaceId = spaceId,
            redirectUri = redirectUri,
            flowToken = flowToken?.takeIf { it.isNotBlank() },
        )
        val value = stateMapper.writeValueAsString(metadata)
        redisTemplate.opsForValue().set(key, value, Duration.ofMinutes(STATE_TTL_MINUTES))
        logger.debug("OAuth state saved: state={}, connectorType={}, spaceId={}", state, connectorType, spaceId)
    }

    /**
     * 校验 OAuth state 参数（兼容旧版 `connectorType:spaceId` 串）
     */
    private fun validateState(state: String, expectedConnectorType: String, expectedSpaceId: Long) {
        consumeAndValidateState(state, expectedConnectorType, expectedSpaceId)
    }

    /**
     * 读取并一次性消费 Redis 中的 OAuth state 元数据。
     *
     * 兼容 S1 JSON 格式 `{"connectorType", "spaceId", "redirectUri", "flowToken"}` 与
     * 旧版 `"connectorType:spaceId"` 字符串；校验通过后立即删除键防止重放。
     */
    private fun consumeAndValidateState(
        state: String,
        expectedConnectorType: String,
        expectedSpaceId: Long?,
    ): OAuthStateMetadata {
        val key = "${OAUTH_STATE_KEY_PREFIX}$state"
        val storedValue = redisTemplate.opsForValue().getAndDelete(key)
        if (storedValue == null) {
            logger.warn("OAuth state not found or expired: state={}", state)
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效或已过期的 state 参数")
        }

        val metadata = parseStateMetadata(state, storedValue)
        if (metadata.connectorType != expectedConnectorType ||
            (expectedSpaceId != null && metadata.spaceId != expectedSpaceId)
        ) {
            logger.warn(
                "OAuth state mismatch: state={}, expected={}:{}, actual={}:{}",
                state, expectedConnectorType, expectedSpaceId, metadata.connectorType, metadata.spaceId,
            )
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "state 参数校验失败")
        }

        logger.debug("OAuth state validated: state={}, spaceId={}", state, metadata.spaceId)
        return metadata
    }

    private fun parseStateMetadata(state: String, storedValue: Any): OAuthStateMetadata {
        return when (storedValue) {
            is String -> {
                val trimmed = storedValue.trim()
                if (trimmed.startsWith("{")) {
                    val parsed = runCatching {
                        stateMapper.readValue(trimmed, OAuthStateMetadata::class.java)
                    }.getOrNull()
                    if (parsed == null || parsed.connectorType.isBlank() || parsed.spaceId <= 0L) {
                        logger.warn("OAuth state JSON value corrupted: state={}, value={}", state, storedValue)
                        throwError(ErrorCodeEnum.INVALID_PARAMETER, "state 参数格式错误")
                    }
                    parsed
                } else {
                    val parts = trimmed.split(":")
                    val parsedSpaceId = if (parts.size == 2) parts[1].toLongOrNull() else null
                    if (parts.size != 2 || parts[0].isBlank() || parsedSpaceId == null) {
                        logger.warn("OAuth state value corrupted: state={}, value={}", state, storedValue)
                        throwError(ErrorCodeEnum.INVALID_PARAMETER, "state 参数格式错误")
                    }
                    OAuthStateMetadata(connectorType = parts[0], spaceId = parsedSpaceId)
                }
            }
            is Map<*, *> -> {
                val connectorType = storedValue["connectorType"] as? String
                val spaceId = (storedValue["spaceId"] as? Number)?.toLong()
                    ?: (storedValue["spaceId"] as? String)?.toLongOrNull()
                if (connectorType.isNullOrBlank() || spaceId == null || spaceId <= 0L) {
                    logger.warn("OAuth state map value corrupted: state={}, value={}", state, storedValue)
                    throwError(ErrorCodeEnum.INVALID_PARAMETER, "state 参数格式错误")
                }
                OAuthStateMetadata(
                    connectorType = connectorType,
                    spaceId = spaceId,
                    redirectUri = storedValue["redirectUri"] as? String ?: "",
                    flowToken = (storedValue["flowToken"] as? String)?.takeIf { it.isNotBlank() },
                )
            }
            else -> {
                logger.warn("OAuth state unsupported type: state={}, type={}", state, storedValue::class.java.name)
                throwError(ErrorCodeEnum.INVALID_PARAMETER, "state 参数格式错误")
            }
        }
    }

    /**
     * 校验 redirectUri 格式
     *
     * 防止开放重定向攻击：
     * - 生产环境：必须 https:// 开头
     * - 开发环境：允许 http://localhost 和 http://127.0.0.1
     * - 禁止 javascript:、data: 等危险 scheme
     */
    private fun validateRedirectUri(redirectUri: String) {
        val lowerUri = redirectUri.lowercase().trim()

        // 禁止危险 scheme
        if (lowerUri.startsWith("javascript:") || lowerUri.startsWith("data:") || lowerUri.startsWith("vbscript:")) {
            logger.warn("Dangerous redirect URI scheme rejected: {}", redirectUri)
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "不允许的 redirect_uri 协议")
        }

        // 允许 https 和开发环境的 http
        val isAllowed = lowerUri.startsWith("https://") ||
            lowerUri.startsWith("http://localhost") ||
            lowerUri.startsWith("http://127.0.0.1") ||
            lowerUri.startsWith("http://[::1]")

        if (!isAllowed) {
            logger.warn("Redirect URI rejected (not https or localhost): {}", redirectUri)
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "redirect_uri 必须使用 HTTPS 协议")
        }
    }
}
