package net.uiam.authn.service.impl

import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authn.service.IOAuth2TokenService
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.entity.ApplicationTypeVocabulary
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationUpdateReq
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.event.ApplicationCreatedEvent
import net.uiam.authn.event.ApplicationSecretRotatedEvent
import net.uiam.authn.event.ApplicationStatusChangedEvent
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.repository.ScopeRepository
import net.uiam.authn.search.ApplicationRsqlFilterAdapter
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import org.springframework.security.authentication.AnonymousAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.crypto.password.PasswordEncoder
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64

@Service
@Transactional(rollbackFor = [Exception::class])
open class ApplicationAdminServiceImpl(
    private val applicationStore: ApplicationRepository,
    private val eventPublisher: ApplicationEventPublisher,
    private val oAuth2TokenService: IOAuth2TokenService,
    private val membershipRepository: MembershipRepository,
    private val tenantService: ITenantBaseService,
    private val passwordEncoder: PasswordEncoder,
    // 024/036：应用停用/删除/吊销全部 token 的撤销通道；可空以便裁剪部署与单测构造
    private val subjectTokenRevocationService: net.uiam.authn.service.ISubjectTokenRevocationService? = null,
    // 054：scope 目录仓储（null = 裁剪部署跳过目录校验；生产装配后 create/update 强制引用目录）
    private val scopeStore: ScopeRepository? = null,
    // 029：租户配额服务（null = 裁剪部署跳过配额预检）
    private val spaceQuotaService: net.uiam.core.service.space.ISpaceQuotaService? = null
) : IApplicationAdminService {

    private val log = LoggerFactory.getLogger(ApplicationAdminServiceImpl::class.java)

    companion object {
        // M2M (SERVICE) 应用默认授权类型
        private val DEFAULT_M2M_GRANT_TYPES = listOf("client_credentials", "refresh_token")
        // 非交互式应用默认 scopes
        private val DEFAULT_M2M_SCOPES = listOf("openid", "profile")
        // WEB/SPA/NATIVE 应用默认授权类型
        private val DEFAULT_INTERACTIVE_GRANT_TYPES = listOf("authorization_code", "refresh_token")
        private val DEFAULT_INTERACTIVE_SCOPES = listOf("openid", "profile", "email")
        // 025：JWK Set 上传上限（轮换窗口最多新旧几组，16 已远超实际需要）
        private const val MAX_JWK_SET_KEYS = 16
        // 025：JWK 私钥材料字段——出现在"公钥"上传中直接拒绝
        private val JWK_PRIVATE_MEMBERS = setOf("d", "p", "q", "dp", "dq", "qi", "k", "oth")
    }

    override fun createApplication(tenantId: String, request: ApplicationCreateReq): ApplicationSecretResp {
        return doCreateApplication(tenantId, request, registrationSource = "admin", registrationTokenUuid = null)
    }

    override fun createDynamicApplication(
        tenantId: String,
        request: ApplicationCreateReq,
        registrationSource: String,
        registrationTokenUuid: String?
    ): ApplicationSecretResp {
        return doCreateApplication(tenantId, request, registrationSource, registrationTokenUuid)
    }

    private fun doCreateApplication(
        tenantId: String,
        request: ApplicationCreateReq,
        registrationSource: String,
        registrationTokenUuid: String?
    ): ApplicationSecretResp {
        val now = Instant.now()
        val ownerTenant = tenantId.toLongOrNull()
            ?: throw IllegalArgumentException("租户ID格式错误")
        if (request.isCrossTenant) {
            assertCanEnableCrossTenant(ownerTenant)
        }

        val isM2m = request.appType == "SERVICE"

        // 根据应用类型确定 grant_types / scopes 默认值
        val grantTypes = when {
            request.grantTypes.isNotEmpty() -> request.grantTypes
            isM2m -> DEFAULT_M2M_GRANT_TYPES
            else -> DEFAULT_INTERACTIVE_GRANT_TYPES
        }
        val scopes = when {
            request.scopes.isNotEmpty() -> request.scopes
            isM2m -> DEFAULT_M2M_SCOPES
            else -> DEFAULT_INTERACTIVE_SCOPES
        }

        // 093：公共客户端（none 认证）不生成 secret——无 secret 是安全模型的一部分，
        // 不是"忘配"；同时强制 PKCE（唯一防线）与显式回调白名单
        val isPublicClient = request.tokenEndpointAuthMethod == "none"
        if (isPublicClient && request.redirectUris.isEmpty()) {
            net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                "公共客户端（none 认证）必须显式配置 redirect_uris，不提供默认回退"
            )
        }

        // 025：private_key_jwt 不签发对称 secret——认证凭证是登记公钥验签的 client_assertion，
        // 落一个用不上的 secret 只增加攻击面；公钥在上传 JWK Set 后生效（创建时可不传，应用先处于无法认证状态）
        val isPrivateKeyJwt = request.tokenEndpointAuthMethod == "private_key_jwt"

        // 054：allowed_scopes 只能引用目录内且启用的 scope（未注册/已停用 → 400）
        validateScopesReference(tenantId, request.scopes)

        // 029：应用数配额预检（软删不计；quota.max_applications=-1 不限；未装配配额服务时跳过）
        spaceQuotaService?.let { quota ->
            if (!quota.canCreateApplication(ownerTenant)) {
                val usage = quota.getQuotaUsage(ownerTenant)
                net.uiam.core.exception.throwError(
                    net.uiam.core.domain.enums.ErrorCodeEnum.QUOTA_EXCEEDED,
                    "应用数量已达配额上限（current: %d, limit: %d）——请删除不再使用的应用或联系管理员调整配额",
                    usage.applicationCount, usage.maxApplications
                )
            }
        }

        val rawSecret = when {
            isPublicClient || isPrivateKeyJwt -> null
            // 嵌入式自举（spec 2026-12-07 §4.1-5）：内部调用可预置 secret 明文（@JsonIgnore
            // 字段不进 HTTP 契约，HTTP 路径恒为 null → 走随机生成，行为不变）
            !request.presetClientSecret.isNullOrBlank() -> request.presetClientSecret
            else -> generateClientSecret()
        }
        // Batch 2D：DCR 动态客户端自动打标 client_trust_level，供令牌签发、Token Exchange 限权与 PDP 自主度封顶消费
        val dcrTrustMetadata = when (registrationSource.lowercase()) {
            "dynamic-open" -> """{"client_trust_level":"UNTRUSTED_DCR"}"""
            "dynamic" -> """{"client_trust_level":"EXTERNAL_MCP_CLIENT"}"""
            else -> null
        }
        val application = ApplicationEntity(
            clientId = request.code,
            name = request.name,
            clientName = request.name,
            description = request.description,
            type = ApplicationTypeVocabulary.toInternal(request.appType),
            tenantId = ownerTenant,
            // 落库只存 {bcrypt} 哈希；明文仅当次响应返回一次；公共客户端无 secret
            secret = rawSecret?.let { encodeClientSecret(it) },
            createdAt = now.atOffset(java.time.ZoneOffset.UTC),
            updatedAt = now.atOffset(java.time.ZoneOffset.UTC),
            status = 1,
            authenticationMethod = request.tokenEndpointAuthMethod,
            // RFC7591：动态注册来源与签发令牌回溯（手工创建恒为 admin/null）
            registrationSource = registrationSource,
            registrationTokenUuid = registrationTokenUuid,
            // 嵌入式自举可预置 metadata（broker/token-exchange 双 policy）；否则回落 DCR trust 打标
            customClientMetadata = request.presetCustomClientMetadata ?: dcrTrustMetadata,
            // 公共客户端强制 PKCE；其余应用按请求或默认 false（行映射兜底同款规则）
            requireProofKey = isPublicClient,
            // 005：refresh token 复用/轮换 per-client 可配（默认 false = 轮换）
            reuseRefreshTokens = request.reuseRefreshTokens ?: false,
            redirectUris = request.redirectUris.takeIf { it.isNotEmpty() }?.let { toJsonArray(it) },
            // 006：end_session 白名单（空列表不落库，保持 NULL 语义）
            postLogoutRedirectUris = request.postLogoutRedirectUris.takeIf { it.isNotEmpty() }?.let { toJsonArray(it) },
            // 持久化 grant_types / scopes（JSON 数组字符串），供 RegisteredClientRepository 加载
            allowedGrantTypes = toJsonArray(grantTypes),
            allowedScopes = toJsonArray(scopes),
            isS2sEnabled = isM2m,
            // 028：品牌字段与标签（此前请求体可传但服务端丢弃）
            logoUrl = request.logoUrl,
            homeUrl = request.homeUrl,
            privacyUrl = request.privacyUrl,
            termsUrl = request.termsUrl,
            tags = request.tags.takeIf { it.isNotEmpty() }?.let { toJsonArray(it) },
            // 托管登录上下文：社交入口默认空间 + 跨租户标记 + 扫码确认自定义深链
            defaultSpaceCode = request.defaultSpaceCode,
            isCrossTenant = request.isCrossTenant,
            qrConfirmDeepLink = request.qrConfirmDeepLink
        )

        val saved = applicationStore.insertApp(application) > 0

        if (!saved) {
            // 落库失败是服务端存储故障（非请求侧可触发），走统一出口 500 system_error，不裸 RuntimeException
            net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.SYSTEM_ERROR, "创建应用失败"
            )
        }

        log.info("Created application: name={}, clientId={}, type={}, grantTypes={}, scopes={}",
            application.name, application.clientId, application.type, grantTypes, scopes)

        // 仅 M2M 应用创建 Service Account / Agent Membership
        if (isM2m) {
            val saMemberType = request.serviceAccountMemberType
                ?.takeIf { it in MembershipEntity.MACHINE_MEMBER_TYPES }
                ?: MembershipEntity.MEMBER_TYPE_SERVICE_ACCOUNT
            val serviceAccountMembership = MembershipEntity(
                tenantId = application.tenantId,
                spaceId = request.spaceId ?: 0L,
                username = "sa-${application.clientId}",
                displayName = application.name,
                memberType = saMemberType,
                applicationId = application.id,
                status = MembershipEntity.STATUS_ACTIVE,
                isPrimary = false
            )
            membershipRepository.insertMembership(serviceAccountMembership)
            log.info("Created {} membership: username=sa-{} for application: {}",
                saMemberType, application.clientId, application.id)
        }

        // 发布应用创建事件，触发密钥对生成
        application.uuid?.let {
            eventPublisher.publishEvent(ApplicationCreatedEvent(it))
        }

        return application.toSecretResp(rawSecret)
    }

    override fun getApplication(id: String): ApplicationResp? {
        return findApplicationEntityByIdentifier(id)?.toResp()
    }

    override fun listApplications(tenantId: String, current: Long, size: Long): Pair<List<ApplicationResp>, Long> {
        val tenantIdLong = tenantId.toLongOrNull() ?: return Pair(emptyList(), 0)

        val pageResult = applicationStore.pageAppsByTenant(tenantIdLong, current, size)
        val resps = pageResult.data.map { it.toResp() }

        return Pair(resps, pageResult.pagination.total)
    }

    override fun pageApplicationsByFilter(
        tenantId: Long,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long,
        tag: String?
    ): PageResult<ApplicationResp> {
        // filter/q 编译为 DB 侧谓词；tenant + 软删基线由仓储层强制追加
        val extra = listOfNotNull(
            ApplicationRsqlFilterAdapter.parse(filter),
            ApplicationRsqlFilterAdapter.keyword(q),
            // 028：tag 过滤——tags 列存 JSON 数组字符串，用带引号等值子串匹配（LIKE，MySQL/PG 语义一致）
            tag?.takeIf { it.isNotBlank() }?.let {
                net.uiam.db.tables.AuthnApplications.AUTHN_APPLICATIONS.TAGS.contains("\"$it\"")
            }
        ).reduceOrNull { acc, next -> acc.and(next) }

        return applicationStore.pageAppsByTenantFilter(
            tenantId = tenantId,
            extraCondition = extra,
            orderBy = ApplicationRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        ).let { page ->
            PageResult.of(
                page.data.map { it.toResp() },
                page.pagination.total,
                page.pagination.page,
                page.pagination.size
            )
        }
    }

    override fun updateApplication(id: String, request: ApplicationUpdateReq): ApplicationResp? {
        val application = findApplicationEntityByIdentifier(id) ?: return null
        if (request.isCrossTenant == true) {
            assertCanEnableCrossTenant(application.tenantId)
        }

        // 025：认证方式切换守卫——切换必须让应用仍有一条可用认证路径
        val previousMethod = application.authenticationMethod
        val newMethod = request.tokenEndpointAuthMethod
        if (newMethod != null && newMethod != previousMethod) {
            if (newMethod == "private_key_jwt") {
                // 切到 private_key_jwt 前必须已登记公钥，否则应用将无法通过任何方式认证
                if (application.jwkSet.isNullOrBlank()) {
                    net.uiam.core.exception.throwError(
                        net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                        "切换到 private_key_jwt 前需先上传应用公钥 JWK Set（PUT /admv1/applications/%s/jwks）", id
                    )
                }
                // 对称 secret 随方法切换移除（多余攻击面）
                application.secret = null
            } else if (previousMethod == "private_key_jwt" && newMethod != "none" && application.secret.isNullOrBlank()) {
                net.uiam.core.exception.throwError(
                    net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                    "从 private_key_jwt 切回 secret 认证前需先生成 client_secret（POST /admv1/applications/%s/reset-secret）", id
                )
            }
        }

        // 更新字段（只更新 ApplicationEntity 中有的字段）
        application.name = request.name
        request.description?.let { application.description = it }
        request.appType?.let { application.type = ApplicationTypeVocabulary.toInternal(it) }
        request.tokenEndpointAuthMethod?.let { application.authenticationMethod = it }
        // 093：redirect_uris 正式落库（此前只进 metadata 或丢弃）
        if (request.redirectUris.isNotEmpty()) {
            application.redirectUris = toJsonArray(request.redirectUris)
        }
        // 006：post_logout_redirect_uris（空列表不覆盖既有值，与 redirect_uris 行为一致）
        if (request.postLogoutRedirectUris.isNotEmpty()) {
            application.postLogoutRedirectUris = toJsonArray(request.postLogoutRedirectUris)
        }
        // 005：refresh 轮换策略按应用可更新
        request.reuseRefreshTokens?.let { application.reuseRefreshTokens = it }
        // 同步更新授权类型与 scopes（保持与创建链路一致）
        if (request.grantTypes.isNotEmpty()) {
            application.allowedGrantTypes = toJsonArray(request.grantTypes)
        }
        if (request.scopes.isNotEmpty()) {
            validateScopesReference(application.tenantId?.toString() ?: "0", request.scopes)
            application.allowedScopes = toJsonArray(request.scopes)
        }
        // 028：品牌字段（null=不更新）与标签（null=不更新，空数组=清空）
        request.logoUrl?.let { application.logoUrl = it }
        request.homeUrl?.let { application.homeUrl = it }
        request.privacyUrl?.let { application.privacyUrl = it }
        request.termsUrl?.let { application.termsUrl = it }
        request.tags?.let { tags ->
            application.tags = if (tags.isEmpty()) null else toJsonArray(tags)
        }
        // 托管登录上下文（null=不更新）
        request.defaultSpaceCode?.let { application.defaultSpaceCode = it }
        request.isCrossTenant?.let { application.isCrossTenant = it }
        request.qrConfirmDeepLink?.let { application.qrConfirmDeepLink = it }
        application.updatedAt = Instant.now().atOffset(java.time.ZoneOffset.UTC)
        val updated = applicationStore.updateApp(application) > 0

        return if (updated) application.toResp() else null
    }

    override fun resetSecret(id: String): ApplicationSecretResp? {
        val application = findApplicationEntityByIdentifier(id) ?: return null

        // 093：公共客户端（none 认证）无 secret 可重置——"伪重置"只会制造误解
        if (application.authenticationMethod == "none") {
            net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.OPERATION_NOT_ALLOWED,
                "公共客户端（none 认证）没有 client_secret，无需重置"
            )
        }

        val newSecret = generateClientSecret()
        // 落库 {bcrypt} 哈希；明文仅当次响应返回一次（旧 secret 随哈希替换立即失效）
        application.secret = encodeClientSecret(newSecret)
        application.updatedAt = Instant.now().atOffset(java.time.ZoneOffset.UTC)

        val updated = applicationStore.updateApp(application) > 0

        if (updated) {
            log.info("Reset secret for application: ${application.name}")
            // 096：密钥重置事件（webhook → application.secret_rotated；只发标识不发密钥）
            publishApplicationEvent(application) {
                ApplicationSecretRotatedEvent(
                    applicationId = it.id ?: -1L,
                    applicationUuid = it.uuid,
                    clientId = it.clientId,
                    tenantId = it.tenantId ?: 0L,
                    tenantCode = tenantCodeOf(it.tenantId)
                )
            }
        }

        return if (updated) {
            application.toSecretResp(newSecret)
        } else {
            null
        }
    }

    // ========== JWK Set 管理（025：private_key_jwt 客户端认证的公钥登记） ==========

    override fun uploadJwks(id: String, keys: List<Map<String, String>>): List<String> {
        val application = findApplicationEntityByIdentifier(id)
            ?: net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.CLIENT_NOT_FOUND, "应用不存在: %s", id
            )

        val validated = validateJwkSet(keys)
        application.jwkSet = JacksonUtils.convertJsonStr(mapOf("keys" to validated))
            ?: net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.SYSTEM_ERROR, "JWK Set 序列化失败"
            )
        application.updatedAt = Instant.now().atOffset(java.time.ZoneOffset.UTC)
        applicationStore.updateApp(application)
        log.info("Uploaded application JWK Set: id={}, kids={}", id, validated.mapNotNull { it["kid"] })
        return validated.mapNotNull { it["kid"] }
    }

    override fun getJwks(id: String): List<Map<String, String>> {
        val application = findApplicationEntityByIdentifier(id)
            ?: net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.CLIENT_NOT_FOUND, "应用不存在: %s", id
            )
        return parseJwkSet(application.jwkSet)
    }

    override fun deleteJwk(id: String, kid: String): List<String> {
        val application = findApplicationEntityByIdentifier(id)
            ?: net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.CLIENT_NOT_FOUND, "应用不存在: %s", id
            )

        val keys = parseJwkSet(application.jwkSet)
        if (keys.none { it["kid"] == kid }) {
            net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR, "kid 不存在: %s", kid
            )
        }
        // 删除最后一个公钥 = private_key_jwt 应用立即无法认证；全量替换请直接 PUT 新集合
        if (keys.size <= 1) {
            net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                "至少须保留一个公钥（删除最后一个将使 private_key_jwt 应用无法认证）"
            )
        }

        val remaining = keys.filter { it["kid"] != kid }
        application.jwkSet = JacksonUtils.convertJsonStr(mapOf("keys" to remaining))
        application.updatedAt = Instant.now().atOffset(java.time.ZoneOffset.UTC)
        applicationStore.updateApp(application)
        log.info("Deleted application JWK: id={}, kid={}, remaining={}", id, kid, remaining.mapNotNull { it["kid"] })
        return remaining.mapNotNull { it["kid"] }
    }

    /** JWK 结构校验：kty ∈ {RSA, EC}、kid 必填且唯一、拒绝一切私钥材料字段 */
    private fun validateJwkSet(keys: List<Map<String, String>>): List<Map<String, String>> {
        if (keys.isEmpty()) {
            net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                "JWK Set 不能为空——至少登记一个公钥"
            )
        }
        if (keys.size > MAX_JWK_SET_KEYS) {
            net.uiam.core.exception.throwError(
                net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                "JWK Set 最多 %d 个密钥", MAX_JWK_SET_KEYS
            )
        }
        val kids = mutableSetOf<String>()
        keys.forEachIndexed { index, jwk ->
            val kty = jwk["kty"]
            if (kty != "RSA" && kty != "EC") {
                net.uiam.core.exception.throwError(
                    net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                    "第 %d 个密钥 kty 仅支持 RSA/EC（收到 %s）", index + 1, kty ?: "缺失"
                )
            }
            val kid = jwk["kid"].orEmpty()
            if (kid.isBlank()) {
                net.uiam.core.exception.throwError(
                    net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                    "第 %d 个密钥缺少 kid", index + 1
                )
            }
            if (!kids.add(kid)) {
                net.uiam.core.exception.throwError(
                    net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                    "kid 重复: %s", kid
                )
            }
            JWK_PRIVATE_MEMBERS.firstOrNull { jwk.containsKey(it) }?.let { member ->
                net.uiam.core.exception.throwError(
                    net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                    "第 %d 个密钥包含私钥材料字段 %s——只允许上传公钥", index + 1, member
                )
            }
            if (kty == "RSA" && (jwk["n"].isNullOrBlank() || jwk["e"].isNullOrBlank())) {
                net.uiam.core.exception.throwError(
                    net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                    "第 %d 个 RSA 公钥缺少 n/e 模数", index + 1
                )
            }
            if (kty == "EC" && (jwk["crv"].isNullOrBlank() || jwk["x"].isNullOrBlank() || jwk["y"].isNullOrBlank())) {
                net.uiam.core.exception.throwError(
                    net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
                    "第 %d 个 EC 公钥缺少 crv/x/y 坐标", index + 1
                )
            }
        }
        return keys
    }

    /** 解析落库的 JWK Set JSON（{"keys":[...]}）；未登记/解析失败返回空列表 */
    @Suppress("UNCHECKED_CAST")
    private fun parseJwkSet(json: String?): List<Map<String, String>> {
        if (json.isNullOrBlank()) return emptyList()
        return runCatching {
            val parsed = JacksonUtils.parseMap(json) ?: return emptyList()
            (parsed["keys"] as? List<Map<String, String>>) ?: emptyList()
        }.getOrDefault(emptyList())
    }

    override fun findServiceAccountMembershipId(id: String): Long? {
        val application = findApplicationEntityByIdentifier(id) ?: return null
        val clientId = application.clientId ?: return null
        return applicationStore.findServiceAccountMembershipIdByClientId(clientId)
    }

    override fun deleteApplication(id: String): Boolean {
        val application = findApplicationEntityByIdentifier(id) ?: return false
        val internalId = application.id ?: return false

        // 024：删除前吊销全部活跃 token（否则存量 JWT 在 TTL 内继续可用、introspect 误报 active）
        revokeClientTokensSafely(internalId.toString())

        // 使用软删除（设置 deleted_at）
        val deleted = applicationStore.softDeleteApp(internalId) > 0

        if (deleted) {
            log.info("Deleted application: $id")
        }

        return deleted
    }

    override fun suspendApplication(id: String): ApplicationResp? {
        val application = findApplicationEntityByIdentifier(id) ?: return null
        val internalId = application.id ?: return null
        val fromStatus = application.status

        // 024：先断流（吊销全部 token）再置状态——反过来会留下停用前的窗口
        revokeClientTokensSafely(internalId.toString())

        application.status = 0
        application.updatedAt = Instant.now().atOffset(java.time.ZoneOffset.UTC)
        val updated = applicationStore.updateApp(application) > 0
        if (!updated) return null

        log.info("Suspended application: {} (clientId={})", id, application.clientId)
        publishApplicationEvent(application) {
            ApplicationStatusChangedEvent(
                applicationId = it.id ?: -1L,
                applicationUuid = it.uuid,
                clientId = it.clientId,
                tenantId = it.tenantId ?: 0L,
                tenantCode = tenantCodeOf(it.tenantId),
                fromStatus = fromStatus,
                toStatus = 0
            )
        }
        return application.toResp()
    }

    override fun activateApplication(id: String): ApplicationResp? {
        val application = findApplicationEntityByIdentifier(id) ?: return null
        val fromStatus = application.status

        application.status = 1
        application.updatedAt = Instant.now().atOffset(java.time.ZoneOffset.UTC)
        val updated = applicationStore.updateApp(application) > 0
        if (!updated) return null

        log.info("Activated application: {} (clientId={})", id, application.clientId)
        publishApplicationEvent(application) {
            ApplicationStatusChangedEvent(
                applicationId = it.id ?: -1L,
                applicationUuid = it.uuid,
                clientId = it.clientId,
                tenantId = it.tenantId ?: 0L,
                tenantCode = tenantCodeOf(it.tenantId),
                fromStatus = fromStatus,
                toStatus = 1
            )
        }
        return application.toResp()
    }

    override fun revokeAllTokens(id: String): Int {
        val application = findApplicationEntityByIdentifier(id) ?: return 0
        val internalId = application.id ?: return 0
        return revokeClientTokensSafely(internalId.toString())
    }

    /** 吊销应用全部 token；撤销服务缺失（裁剪部署）时跳过并告警 */
    private fun revokeClientTokensSafely(registeredClientId: String): Int {
        val revocation = subjectTokenRevocationService ?: run {
            log.warn("SubjectTokenRevocationService unavailable, skip token revocation for client {}", registeredClientId)
            return 0
        }
        return runCatching { revocation.revokeClientTokens(registeredClientId) }
            .onFailure { log.error("Revoke tokens for client {} failed", registeredClientId, it) }
            .getOrDefault(0)
    }

    private fun publishApplicationEvent(application: ApplicationEntity, build: (ApplicationEntity) -> Any) {
        runCatching { eventPublisher.publishEvent(build(application)) }
            .onFailure { log.warn("publish application lifecycle event failed: {}", it.message) }
    }

    private fun tenantCodeOf(tenantId: Long?): String? =
        tenantId?.let { runCatching { tenantService.getById(it)?.code }.getOrNull() }

    override fun listTokens(id: String): List<Map<String, Any>> {
        log.info("查询应用Token列表: appId={}", id)

        // 1. 根据 appId 查询应用
        val application = findApplicationEntityByIdentifier(id)
        log.info("查询到的应用: id={}, name={}, clientId={}",
            application?.id, application?.name, application?.clientId)

        if (application == null) {
            log.warn("应用不存在: appId={}", id)
            return emptyList()
        }

        // 2. 通过 OAuth2TokenService 查询该应用的所有有效 Token
        //    注意：registered_client_id 存储的是 authn_applications.id（非 clientId 字符串）
        val registeredClientId = application.id?.toString()
        if (registeredClientId == null) {
            log.warn("应用的 ID 为空: appId={}", id)
            return emptyList()
        }

        log.info("准备查询 registeredClientId={} 的所有Token", registeredClientId)
        val tokens = oAuth2TokenService.listActiveTokensByClient(registeredClientId)

        log.info("应用 {} 共有 {} 个有效Token", application.name, tokens.size)

        return tokens
    }

    // ========== 辅助方法 ==========

    private val secureRandom = SecureRandom()

    /**
     * 生成高强度 client_secret：`cs-` 前缀 + 32 字节 SecureRandom（base64url 无填充，约 256 bit 熵）。
     * 前缀便于在日志/密钥扫描器中识别泄露。
     */
    private fun generateClientSecret(): String {
        val bytes = ByteArray(32)
        secureRandom.nextBytes(bytes)
        return "cs-" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    /** client_secret 落库编码：{bcrypt} 前缀，与 UiamRegisteredClientRepository 读取端约定一致 */
    private fun encodeClientSecret(plain: String): String = "{bcrypt}" + passwordEncoder.encode(plain)

    /** 创建/重置成功时的一次性响应：明文 secret 仅此一次返回 */
    private fun ApplicationEntity.toSecretResp(rawSecret: String?): ApplicationSecretResp {
        return ApplicationSecretResp(
            id = uuid,
            internalId = id,
            clientId = clientId,
            name = name,
            clientSecret = rawSecret,
            secretExposedAt = Instant.now().atOffset(java.time.ZoneOffset.UTC)
        )
    }

    /**
     * 054：allowed_scopes 目录校验——申请集合必须 ⊆ 目录内且启用的 scope。
     * scopeStore 未装配（裁剪部署/既有单测）时跳过；租户 id 解析失败同抛错（与落库口径一致）。
     */
    private fun validateScopesReference(tenantId: String, scopes: List<String>) {
        val store = scopeStore ?: return
        if (scopes.isEmpty()) return
        val ownerTenant = tenantId.toLongOrNull()
            ?: throw IllegalArgumentException("租户ID格式错误")
        val requested = scopes.map { it.trim() }.filter { it.isNotBlank() }
        if (requested.isEmpty()) return
        val enabled = store.findEnabledCodes(requested, ownerTenant)
        val rejected = requested.filter { it !in enabled }
        net.uiam.core.exception.throwError(
            rejected.isNotEmpty(),
            net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR,
            "scope 未注册或已停用: %s——请先在 /admv1/scopes 注册", rejected.joinToString(" ")
        )
    }

    /** 将字符串列表序列化为 JSON 数组字符串（供 allowed_grant_types / allowed_scopes 列存储） */
    private fun toJsonArray(list: List<String>): String {
        return JacksonUtils.convertJsonStr(list) ?: "[]"
    }

    /** 将 JSON 数组字符串反序列化为字符串列表，解析失败返回空列表 */
    private fun fromJsonArray(json: String?): List<String> {
        if (json.isNullOrBlank()) return emptyList()
        return JacksonUtils.parseList(json, String::class.java) ?: emptyList()
    }

    /**
     * 3A 跨租户应用治理守卫：仅允许无外部 HTTP 认证上下文的内部启动/初始化调用，
     * 或具备 `ROLE_system_admin` 且处于 `"system"` 租户上下文的管理员开启 `is_cross_tenant = true`。
     */
    private fun assertCanEnableCrossTenant(tenantIdLong: Long?) {
        val auth = SecurityContextHolder.getContext().authentication
        val hasExternalAuth = auth != null &&
            auth.isAuthenticated &&
            auth !is AnonymousAuthenticationToken

        val ctxTenantCode = RequestContext.getTenantCode().takeIf { it.isNotBlank() }
        val appTenantCode = tenantIdLong?.let {
            runCatching { tenantService.getById(it)?.code }.getOrNull()
        }?.takeIf { it.isNotBlank() }

        if (!hasExternalAuth) {
            if (ctxTenantCode != null && ctxTenantCode != RequestContext.SYSTEM_TENANT_CODE) {
                throwError(
                    ErrorCodeEnum.ACCESS_DENIED,
                    "仅系统管理员可在 system 租户下启用跨租户应用（is_cross_tenant）"
                )
            }
            return
        }

        val isSystemAdmin = auth.authorities.any { it.authority == "ROLE_system_admin" }
        val inSystemTenant =
            (ctxTenantCode == null || ctxTenantCode == RequestContext.SYSTEM_TENANT_CODE) &&
                (appTenantCode == RequestContext.SYSTEM_TENANT_CODE ||
                    (appTenantCode == null && ctxTenantCode == RequestContext.SYSTEM_TENANT_CODE))

        if (!isSystemAdmin || !inSystemTenant) {
            throwError(
                ErrorCodeEnum.ACCESS_DENIED,
                "仅系统管理员可在 system 租户下启用跨租户应用（is_cross_tenant）"
            )
        }
    }

    private fun findApplicationEntityByIdentifier(id: String): ApplicationEntity? {
        if (id.isBlank()) {
            return null
        }
        return applicationStore.findAppByUuidOrId(id)
    }

    private fun ApplicationEntity.toResp(): ApplicationResp {
        val tenant = tenantId?.let { tenantService.getById(it) }

        return ApplicationResp(
            id = uuid ?: throw IllegalStateException("应用UUID为空: ${id ?: "unknown"}"),
            internalId = id,
            code = clientId ?: "",  // 使用 clientId 作为 code
            name = name ?: "",
            description = description,
            appType = ApplicationTypeVocabulary.toExternal(type) ?: "WEB",
            protocol = protocol,
            clientId = clientId ?: "",
            tenantId = tenant?.id,
            internalTenantId = tenantId,
            redirectUris = fromJsonArray(redirectUris),
            postLogoutRedirectUris = fromJsonArray(postLogoutRedirectUris),
            grantTypes = fromJsonArray(allowedGrantTypes),
            scopes = fromJsonArray(allowedScopes),
            tokenEndpointAuthMethod = authenticationMethod ?: "client_secret_basic",
            jwksKids = parseJwkSet(jwkSet).mapNotNull { it["kid"] },
            reuseRefreshTokens = reuseRefreshTokens,
            tags = fromJsonArray(tags),
            status = when (status) {
                1 -> "ACTIVE"
                0 -> "SUSPENDED"
                -1 -> "LOCKED"
                else -> "PENDING"
            },
            logoUrl = logoUrl,
            homeUrl = homeUrl,
            privacyUrl = privacyUrl,
            termsUrl = termsUrl,
            defaultSpaceCode = defaultSpaceCode,
            qrConfirmDeepLink = qrConfirmDeepLink,
            isCrossTenant = isCrossTenant,
            approvalNotes = null,
            createdAt = createdAt ?: java.time.OffsetDateTime.now(),
            updatedAt = updatedAt ?: java.time.OffsetDateTime.now()
        )
    }
}
