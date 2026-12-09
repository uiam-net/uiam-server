package net.uiam.server.service

import tools.jackson.databind.ObjectMapper
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.transaction.support.TransactionSynchronization
import org.springframework.transaction.support.TransactionSynchronizationManager
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.IApplicationSpaceService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.authz.domain.enums.SpecialRoleEnum
import net.uiam.authz.service.IRoleService
import net.uiam.core.config.EmbeddedModeProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.SpaceCreateReq
import net.uiam.core.domain.req.TenantCreateReq
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.TenantRepository
import net.uiam.core.repository.WebhookRepository
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.impl.SaveWebhookReq
import net.uiam.core.service.impl.WebhookServiceImpl
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.tenant.ITenantSettingsService
import net.uiam.core.service.user.ISpaceService
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import net.uiam.dept.domain.req.CreateOrgReq
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.dept.service.IOrganizationService
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.time.Instant
import java.time.ZoneOffset

/**
 * 嵌入式单租户幂等自举（spec 2026-12-07 §4.1-5）。
 *
 * `uiam.embedded.enabled=true` 时由 [net.uiam.server.runner.EmbeddedBootstrapRunner]
 * 在每次启动时调用：单事务内幂等播种唯一租户 + default/eiam 空间 + 根组织 + 初始管理员 +
 * 登录客户端 + Broker M2M 应用（含双 policy metadata 与 SA 授权）+ 租户级 webhook。
 * 幂等语义 = 命中即跳过/对齐，绝不覆盖运营者在两次启动之间的人工改动（管理员密码不覆盖、
 * secret 未变更时零写、webhook 走更新不重复建）。
 *
 * 范式照抄 SystemInitService / TenantProvisioningService：service 内切 RequestContext；
 * 上下文切换走 withTenantContext 的 snapshot/restore（finally 恢复进入前快照）。
 * 唯一例外是密钥预热：RSA-2048 生成耗时不进 DB 事务，注册为事务 afterCommit 回调
 * （提交后调用 applicationKeyService.ensureActiveKey，供 /oidc/jwks 立即可读）。
 */
@Service
open class EmbeddedBootstrapService(
    private val tenantService: ITenantService,
    private val spaceService: ISpaceService,
    private val organizationService: IOrganizationService,
    private val membershipInternalService: IMembershipInternalService,
    private val credentialBaseService: ICredentialBaseService,
    private val roleService: IRoleService,
    private val tenantSettingsService: ITenantSettingsService,
    private val applicationAdminService: IApplicationAdminService,
    private val applicationSpaceService: IApplicationSpaceService,
    private val applicationKeyService: IApplicationKeyService,
    private val applicationRepository: ApplicationRepository,
    private val tenantRepository: TenantRepository,
    private val webhookRepository: WebhookRepository,
    private val webhookService: WebhookServiceImpl,
    private val redisLoginAttemptTracker: RedisLoginAttemptTracker,
    private val passwordEncoder: PasswordEncoder,
    @Qualifier("internalJsonMapper") private val objectMapper: ObjectMapper
) {

    private val logger = LoggerFactory.getLogger(EmbeddedBootstrapService::class.java)

    /**
     * 在指定租户上下文中执行 [block]。
     *
     * snapshot/restore 范式照抄 `TenantProvisioningService.withTenantContext`：
     * 进入前取 [RequestContext.getSnapshot]，finally 里 [RequestContext.restoreFrom] 恢复，
     * 不做 `RequestContext.clear()`——否则会移除整个 ThreadLocal（含外层 HTTP 请求的
     * userId/space 等状态），第一个块退出后本次请求剩余步骤全部失去上下文。
     */
    private fun <T> withTenantContext(
        tenantId: Long, tenantCode: String, spaceId: Long? = null, block: () -> T
    ): T {
        val snapshot = RequestContext.getSnapshot()
        RequestContext.setTenant(tenantId, tenantCode)
        spaceId?.let { RequestContext.setSpaceId(it) }
        return try {
            block()
        } finally {
            RequestContext.restoreFrom(snapshot)
        }
    }

    @Transactional(rollbackFor = [Exception::class])
    open fun bootstrap(props: EmbeddedModeProperties): EmbeddedBootstrapResult {
        // ---- 1. 唯一租户（绝不创建 system 租户；settings 只在建租户当次初始化，重调不重置） ----
        val tenant = tenantService.getTenantByCode(props.tenantCode)
        val tenantResp: TenantResp
        val tenantCreated: Boolean
        if (tenant != null) {
            // 独占检查（嵌入租户已存在）：按内部 id 排除自身后再查——code 被改 / 遗留行也算外来租户
            val existingId = tenant.internalId
                ?: throw IllegalStateException("嵌入式自举：租户内部ID为空: ${props.tenantCode}")
            ensureDatabaseExclusivity(existingId, props.tenantCode)
            tenantResp = tenant
            tenantCreated = false
        } else {
            // 独占检查（嵌入租户尚不存在）：此刻库内任何租户都是外来租户。必须在 createTenant
            // 之前检查——否则 tenantCode 变更会静默造出第二个租户
            ensureDatabaseExclusivity(null, props.tenantCode)
            tenantResp = tenantService.createTenant(
                TenantCreateReq(code = props.tenantCode, name = props.tenantName, type = "ENTERPRISE")
            )
            tenantCreated = true
        }
        val tenantId = tenantResp.internalId
            ?: throw IllegalStateException("嵌入式自举：租户内部ID为空: ${props.tenantCode}")
        val tenantCode = tenantResp.code ?: props.tenantCode
        if (tenantCreated) {
            // -1/-1 对齐 SystemInitService：配额由 tenant_tenants.quota_* 承载，settings 不设隐性上限
            tenantSettingsService.initTenantSettings(tenantId, maxUsers = -1, maxSpaces = -1)
        }

        // ---- 2. 默认空间与根组织 ----
        val space = withTenantContext(tenantId, tenantCode) { ensureDefaultSpace(tenantId) }
        val spaceId = space.internalId
            ?: throw IllegalStateException("嵌入式自举：默认空间内部ID为空: $DEFAULT_SPACE_CODE")
        withTenantContext(tenantId, tenantCode) { ensureRootOrg(tenantId, tenantResp.id) }

        // ---- 3. 初始管理员（已存在则保留既有密码，仅幂等重绑内置角色） ----
        val adminMembershipId = withTenantContext(tenantId, tenantCode) {
            ensureAdmin(tenantId, spaceId, props)
        }

        // ---- 4. 登录客户端（存在即复用，不重建不绑空间） ----
        val loginClientInternalId = withTenantContext(tenantId, tenantCode) {
            ensureLoginClient(tenantId, space, props)
        }

        // ---- 5. Broker M2M 应用与 SA 授权（存在则对齐 secret/grantTypes/metadata） ----
        val brokerApplicationInternalId = withTenantContext(tenantId, tenantCode) {
            ensureBrokerClient(tenantId, props)
        }

        // ---- 6. 租户级 webhook（未配置 webhookUrl 整步跳过；spaceId=0 上下文内判存/落库） ----
        withTenantContext(tenantId, tenantCode, WEBHOOK_SPACE_ID) { ensureWebhook(tenantId, props) }

        // ---- 事务提交后密钥预热：RSA-2048 生成耗时不进 DB 事务 ----
        warmUpLoginKeyAfterCommit(loginClientInternalId)

        logger.info(
            "嵌入式单租户自举完成: tenant={}({}), space={}, admin={}, loginClient={}, broker={}",
            tenantCode, tenantId, spaceId, adminMembershipId, loginClientInternalId, brokerApplicationInternalId
        )
        return EmbeddedBootstrapResult(
            tenantId = tenantId,
            tenantCode = tenantCode,
            tenantUuid = tenantResp.id,
            defaultSpaceId = spaceId,
            adminMembershipId = adminMembershipId,
            loginClientInternalId = loginClientInternalId,
            brokerApplicationInternalId = brokerApplicationInternalId
        )
    }

    /**
     * 嵌入式单租户独占检查（评审 ruling 1）：库内除 [tenantId] 指定的嵌入租户外不得存在任何
     * 其他未删除租户；[tenantId] = null 表示嵌入租户尚未创建——此刻任何存量租户都算外来租户。
     *
     * 按「内部 id」而非 code 判同：改名 / 遗留 code 的行必须计入外来租户。检测到外来租户
     * 即抛 [IllegalStateException] 拒绝启动（整单回滚）：嵌入式模式下 `/v1/login` 不经
     * TenantResolverFilter、SpaceContextFilter 信任 JWT tenant_id claim，外来租户的存量
     * 请求会在嵌入式形态下继续工作——这是必须独占数据库的原因。
     */
    private fun ensureDatabaseExclusivity(tenantId: Long?, embeddedTenantCode: String) {
        val foreign = tenantRepository.findTenantsExcluding(tenantId)
        if (foreign.isEmpty()) {
            return
        }
        val codes = foreign.map { it.code ?: "<no-code>" }.distinct().take(5).joinToString(", ")
        throw IllegalStateException(
            "嵌入式单租户模式要求独占数据库：检测到 ${foreign.size} 个非嵌入租户（$codes），" +
                "请求嵌入租户 code=$embeddedTenantCode，请使用空库或清除其他租户后重启"
        )
    }

    /** code="default"、mode="eiam"、tier="tenant"（spec §4.1-5 第 2 步） */
    private fun ensureDefaultSpace(tenantId: Long): SpaceResp {
        val existing = spaceService.getByCode(tenantId, DEFAULT_SPACE_CODE)
        if (existing != null) {
            return existing
        }
        return spaceService.createSpace(
            SpaceCreateReq(
                code = DEFAULT_SPACE_CODE,
                name = "默认空间",
                description = "嵌入式单租户默认空间",
                mode = "eiam",
                tier = "tenant"
            )
        )
    }

    /** 根组织 code="default"（对齐 SystemInitService.createDefaultOrganization） */
    private fun ensureRootOrg(tenantId: Long, tenantUuid: String?): OrganizationResp? {
        val existing = organizationService.getByCode(tenantId, DEFAULT_ORG_CODE)
        if (existing != null) {
            return existing
        }
        return organizationService.create(
            CreateOrgReq(
                tenantId = tenantUuid ?: tenantId.toString(),
                parentId = null,
                type = OrganizationTypeEnum.DEPARTMENT,
                code = DEFAULT_ORG_CODE,
                name = "默认组织",
                description = "嵌入式单租户默认组织",
                leaderId = null
            )
        )
    }

    /**
     * 按 (tenantId, adminUsername) 查重：已存在则保留既有密码不覆盖（尊重运营者改密），
     * 仅幂等重绑内置角色；不存在则创建 ADMIN 成员 + 初始密码 + 解锁登录节流器。
     */
    private fun ensureAdmin(tenantId: Long, spaceId: Long, props: EmbeddedModeProperties): Long? {
        val existing = membershipInternalService.getByIdentifierInTenant(tenantId, props.adminUsername)
        if (existing != null) {
            bindAdminRoles(existing.id, tenantId)
            return existing.id
        }

        val membership = membershipInternalService.createWithProfile(
            tenantId = tenantId,
            spaceId = spaceId,
            username = props.adminUsername,
            displayName = props.adminUsername,
            memberType = MembershipEntity.MEMBER_TYPE_ADMIN
        )
        val membershipId = membership.id
            ?: throw IllegalStateException("嵌入式自举：管理员成员创建失败（内部ID为空）: ${props.adminUsername}")
        credentialBaseService.createPasswordCredentialForMembership(
            membershipId = membershipId,
            tenantId = tenantId,
            identifier = props.adminUsername,
            password = props.adminPassword
        )
        // 解锁 identifier 口径对齐 SystemInitService："${tenantId}:${username}"；
        // 节流器状态是辅助数据，Redis 抖动不应阻断自举（对齐 SystemInitService 的非致命口径）
        try {
            redisLoginAttemptTracker.unlock("$tenantId:${props.adminUsername}")
        } catch (e: Exception) {
            logger.warn("清除管理员登录锁定失败（可能不存在）: {}", e.message)
        }
        bindAdminRoles(membershipId, tenantId)
        return membershipId
    }

    /** 幂等绑定内置 tenant_admin + space_admin（不绑 system_admin） */
    private fun bindAdminRoles(membershipId: Long?, tenantId: Long) {
        if (membershipId == null) {
            return
        }
        bindRole(membershipId, tenantId, SpecialRoleEnum.TENANT_ADMIN) { subjectId, roleId ->
            roleService.assignToUser(subjectId, roleId, createdBy = subjectId, spaceId = null)
        }
        bindRole(membershipId, tenantId, SpecialRoleEnum.SPACE_ADMIN) { subjectId, roleId ->
            roleService.assignToUser(subjectId, roleId, createdBy = subjectId, spaceId = null)
        }
    }

    /**
     * 内置角色解析与分配：tenant_id=0 全局模板优先、租户级回退（Liquibase 播种口径，
     * 同 SystemInitService/TenantProvisioningService）；缺失即业务异常整单回滚（fail-fast）。
     */
    private fun bindRole(subjectId: Long, tenantId: Long, role: SpecialRoleEnum, assign: (Long, Long) -> Unit) {
        val roleResp = roleService.getByCode(0L, role.code)
            ?: roleService.getByCode(tenantId, role.code)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "内置角色 %s 缺失，请先完成系统初始化", role.code)
        val roleId = roleResp.internalId
            ?: throw IllegalStateException("内置角色 ${role.code} 内部ID为空")
        assign(subjectId, roleId)
    }

    /** clientId = {tenantCode}-login-client（ApplicationJwkSource 嵌入式解析同款 id）；存在即复用 */
    private fun ensureLoginClient(tenantId: Long, space: SpaceResp, props: EmbeddedModeProperties): Long {
        val loginClientId = props.loginClientId()
        val existing = applicationRepository.findAppByClientId(loginClientId)
        if (existing != null) {
            return existing.id
                ?: throw IllegalStateException("嵌入式自举：登录客户端内部ID为空: $loginClientId")
        }

        val created = applicationAdminService.createApplication(
            tenantId.toString(),
            ApplicationCreateReq(
                code = loginClientId,
                name = "UIAM Login Client",
                description = "嵌入式单租户内置登录客户端，用于用户名密码登录",
                appType = "WEB",
                redirectUris = listOf("http://localhost:3000/callback"),
                grantTypes = listOf("password", "authorization_code", "refresh_token"),
                scopes = listOf("openid", "profile", "email"),
                tokenEndpointAuthMethod = "client_secret_basic",
                isDefaultLogin = true,
                logoUrl = null,
                homeUrl = null,
                privacyUrl = null,
                termsUrl = null,
                defaultSpaceCode = DEFAULT_SPACE_CODE
            )
        )
        // 绑定默认空间（grantAccess 内部走 andTenantIdIfScoped 谓词，须在租户上下文内调用）；
        // 刚创建行的 uuid 为空属库内缺陷（列 NOT NULL + 默认 uuidv7）——绝不静默跳过绑定（评审 ruling 3）
        val appUuid = created.id
            ?: throw IllegalStateException("嵌入式自举：登录客户端UUID为空，无法绑定默认空间: $loginClientId")
        applicationSpaceService.grantAccess(appUuid, space.id)
        return created.internalId
            ?: throw IllegalStateException("嵌入式自举：登录客户端内部ID为空: $loginClientId")
    }

    /**
     * Broker M2M 应用（spec §4.1-5 第 5 步）：
     * - 不存在：经 presetClientSecret/presetCustomClientMetadata 创建（secret 明文由
     *   ApplicationAdminServiceImpl 统一落 "{bcrypt}" 哈希）；
     * - 已存在：原始 BCrypt 比对 secret——一致零写跳过；不一致轮换为
     *   "{bcrypt}" + encode(新 secret)（支持改 .env 轮换），并把 allowedGrantTypes 与
     *   customClientMetadata 对齐到配置值；
     * - SA（sa-${brokerClientId}）以 MACHINE 主体幂等绑内置 tenant_admin（spaceId = null）。
     *
     * @return 应用内部 id（结果清单用）
     */
    private fun ensureBrokerClient(tenantId: Long, props: EmbeddedModeProperties): Long? {
        val existing = applicationRepository.findAppByClientId(props.brokerClientId)
        val internalId = if (existing == null) {
            val created = applicationAdminService.createApplication(
                tenantId.toString(),
                ApplicationCreateReq(
                    code = props.brokerClientId,
                    name = BROKER_CLIENT_NAME,
                    description = "嵌入式单租户预置的 Agent Broker M2M 客户端",
                    appType = "SERVICE",
                    // M2M 无回调/品牌字段，显式 null（无默认值参数）
                    redirectUris = emptyList(),
                    logoUrl = null,
                    homeUrl = null,
                    privacyUrl = null,
                    termsUrl = null,
                    grantTypes = BROKER_GRANT_TYPES,
                    scopes = BROKER_SCOPES,
                    presetClientSecret = props.brokerClientSecret,
                    presetCustomClientMetadata = brokerPolicyMetadataJson(props),
                    spaceId = 0L
                )
            )
            // 刚创建行的雪花 id 为空属库内缺陷（列 NOT NULL）——绝不静默返回 null（评审 ruling 2）
            created.internalId
                ?: throw IllegalStateException("嵌入式自举：Broker M2M 应用内部ID为空: ${props.brokerClientId}")
        } else {
            alignExistingBrokerClient(existing, props)
            existing.id
        }
        bindBrokerServiceAccount(tenantId, props)
        return internalId
    }

    /** 已存在 broker 应用：secret 比对 + grantTypes/metadata 对齐，全部一致则零写 */
    private fun alignExistingBrokerClient(existing: ApplicationEntity, props: EmbeddedModeProperties) {
        // 存量口径 "{bcrypt}<bcrypt-hash>"；明文对哈希比对（不 double-encode）
        val secretMatches = existing.secret?.let {
            passwordEncoder.matches(props.brokerClientSecret, it.removePrefix("{bcrypt}"))
        } == true
        val desiredMetadata = brokerPolicyMetadataJson(props)
        val grantsAligned = parseGrants(existing.allowedGrantTypes) == BROKER_GRANT_TYPES
        val metadataAligned = jsonEquals(existing.customClientMetadata, desiredMetadata)
        if (secretMatches && grantsAligned && metadataAligned) {
            return
        }
        if (!secretMatches) {
            existing.secret = "{bcrypt}" + passwordEncoder.encode(props.brokerClientSecret)
        }
        existing.allowedGrantTypes = JacksonUtils.convertJsonStr(BROKER_GRANT_TYPES)
        existing.customClientMetadata = desiredMetadata
        existing.updatedAt = Instant.now().atOffset(ZoneOffset.UTC)
        applicationRepository.updateApp(existing)
        logger.info("Broker M2M 应用已对齐（secret 轮换={}）: clientId={}", !secretMatches, props.brokerClientId)
    }

    /** SA（sa-${brokerClientId}）MACHINE 主体幂等绑内置 tenant_admin，spaceId = null */
    private fun bindBrokerServiceAccount(tenantId: Long, props: EmbeddedModeProperties) {
        // 运营者误删 SA 成员时带病启动会让 Broker 稍后只报不透明的权限错误——fail-fast，
        // 不自动重建成员（评审 ruling 4）
        val saMembershipId = applicationRepository.findServiceAccountMembershipIdByClientId(props.brokerClientId)
            ?: throw IllegalStateException(
                "嵌入式自举：Broker M2M 应用缺少 SERVICE_ACCOUNT 成员 sa-${props.brokerClientId}，" +
                    "无法绑定内置 tenant_admin 角色，请恢复该成员或删除重建 Broker 应用后重启"
            )
        bindRole(saMembershipId, tenantId, SpecialRoleEnum.TENANT_ADMIN) { subjectId, roleId ->
            roleService.assignToMachine(subjectId, roleId, createdBy = subjectId, spaceId = null)
        }
    }

    /** webhook 幂等注册：name 幂等键，命中走 update（事件集 + secret + url 全量对齐），未配置整步跳过 */
    private fun ensureWebhook(tenantId: Long, props: EmbeddedModeProperties) {
        val url = props.webhookUrl?.takeIf { it.isNotBlank() } ?: return
        check(!props.webhookSecret.isNullOrBlank()) {
            "uiam.embedded.webhook-secret 必须与 webhook-url 同时配置"
        }
        val existing = webhookRepository.findByTenantAndName(tenantId, WEBHOOK_SPACE_ID, EMBEDDED_WEBHOOK_NAME)
        val req = SaveWebhookReq(
            name = EMBEDDED_WEBHOOK_NAME,
            url = url,
            events = EMBEDDED_WEBHOOK_EVENTS,
            secret = props.webhookSecret
        )
        if (existing == null) {
            webhookService.create(req)
        } else {
            val webhookId = existing.id
                ?: throw IllegalStateException("嵌入式自举：已有 webhook 内部ID为空: $EMBEDDED_WEBHOOK_NAME")
            webhookService.update(webhookId, req)
        }
    }

    /**
     * 密钥预热挂在事务 afterCommit（评审 ruling 1：不进 DB 事务）。单元测试等无事务场景
     * （synchronization 未激活）直接内联执行，行为等价（各写路径自动提交）。
     */
    private fun warmUpLoginKeyAfterCommit(loginClientInternalId: Long) {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(object : TransactionSynchronization {
                override fun afterCommit() {
                    applicationKeyService.ensureActiveKey(loginClientInternalId)
                }
            })
        } else {
            applicationKeyService.ensureActiveKey(loginClientInternalId)
        }
    }

    /** spec §4.1-5 的双 policy metadata（allowed_audiences 来自配置 props.allowedAudiences） */
    private fun brokerPolicyMetadataJson(props: EmbeddedModeProperties): String {
        val metadata = linkedMapOf(
            "agent_broker_policy" to linkedMapOf(
                "enabled" to true,
                "allowed_audiences" to props.allowedAudiences,
                "allow_delegation_on_behalf_of" to true,
                "allow_autonomous_issuance" to true,
                "max_hosted_agents_per_tenant" to 500,
                "unknown_tool_mode" to "POLICY_FALLBACK"
            ),
            "token_exchange_claim_policy" to linkedMapOf(
                "allowed_principal_types" to listOf("workflow-runner", "chat-session", "preset-sync"),
                "allowed_extra_claims" to listOf("tenant_id", "run_uuid", "session_uuid", "trace_id"),
                "allow_external_tenant_id" to true,
                "ttl_overrides_seconds" to linkedMapOf("chat-session" to 86400),
                "max_ttl_seconds" to 86400
            )
        )
        return objectMapper.writeValueAsString(metadata)
    }

    private fun parseGrants(json: String?): List<String> {
        if (json.isNullOrBlank()) return emptyList()
        return runCatching { JacksonUtils.parseList(json, String::class.java) }.getOrNull().orEmpty()
    }

    /** 结构化 JSON 对比（键序/空白不敏感），解析失败视为不一致（触发对齐重写） */
    private fun jsonEquals(stored: String?, desired: String): Boolean {
        if (stored.isNullOrBlank()) {
            return false
        }
        val a = runCatching { JacksonUtils.parseMap(stored) }.getOrNull() ?: return false
        val b = runCatching { JacksonUtils.parseMap(desired) }.getOrNull() ?: return false
        return a == b
    }

    companion object {
        const val DEFAULT_SPACE_CODE = "default"
        const val DEFAULT_ORG_CODE = "default"

        /** Broker M2M 应用显示名（spec 未指定，取描述性缺省） */
        const val BROKER_CLIENT_NAME = "UIAM Broker Client"

        /** Broker M2M 授权类型与 scopes（spec §4.1-5 第 5 步） */
        val BROKER_GRANT_TYPES = listOf("client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange")
        val BROKER_SCOPES = listOf("openid", "profile", "email")

        /** 租户级 webhook（space_id=0）幂等键与订阅事件集（spec §4.1-5 第 6 步） */
        const val EMBEDDED_WEBHOOK_NAME = "uiam-embedded-webhook"
        const val WEBHOOK_SPACE_ID = 0L
        val EMBEDDED_WEBHOOK_EVENTS = listOf(
            "user.created", "user.updated", "user.disabled", "user.activated",
            "agent.created", "agent.activated", "agent.suspended", "agent.retired",
            "agent.orphaned", "agent.approval.requested", "agent.approval.decided",
            "token.revoked"
        )
    }
}

/**
 * 自举结果清单（值对象）：记录播种/复用到的内部锚点，供 runner 日志与调用方核对。
 */
data class EmbeddedBootstrapResult(
    val tenantId: Long,
    val tenantCode: String,
    val tenantUuid: String?,
    val defaultSpaceId: Long,
    val adminMembershipId: Long?,
    val loginClientInternalId: Long,
    val brokerApplicationInternalId: Long?
)
