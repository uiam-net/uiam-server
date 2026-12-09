package net.uiam.authn.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.entity.ApplicationKeyEntity
import net.uiam.authn.domain.entity.ApplicationSpaceEntity
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.core.repository.andTenantScoped
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.AuthnAppKeyConfigs
import net.uiam.db.tables.AuthnAppKeys
import net.uiam.db.tables.AuthnAppSpaceBindings
import net.uiam.db.tables.AuthnApplications
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.Instant
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class ApplicationRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // ================================ 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))） ================================

    private val appT = AuthnApplications.AUTHN_APPLICATIONS
    private val appTable = appT
    private val appAllFields = appT.fields()

    private val keyT = AuthnAppKeys.AUTHN_APP_KEYS
    private val keyTable = keyT
    private val keyAllFields = keyT.fields()

    // authn_app_key_configs: 当前未在查询方法中使用，仅保留类型安全表引用
    @Suppress("unused")
    private val configT = AuthnAppKeyConfigs.AUTHN_APP_KEY_CONFIGS

    private val spaceT = AuthnAppSpaceBindings.AUTHN_APP_SPACE_BINDINGS
    private val spaceTable = spaceT
    private val spaceAllFields = spaceT.fields()

    // ================================ Application CRUD ================================

    open fun findAppById(id: Long): ApplicationEntity? {
        return dsl.select(*appAllFields)
            .from(appTable)
            .where(appT.ID.eq(id).andTenantIdIfScoped(appT))
            .limit(1)
            .fetchOne(::mapApp)
    }

    open fun findAppByUuid(uuid: String): ApplicationEntity? {
        return dsl.select(*appAllFields)
            .from(appTable)
            .where(appT.UUID.eq(uuid).andTenantIdIfScoped(appT))
            .and(appT.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapApp)
    }

    open fun findAppByUuidOrId(id: String): ApplicationEntity? {
        val numericId = id.toLongOrNull()
        if (numericId != null) {
            val byId = findAppById(numericId)
            if (byId?.deletedAt == null) return byId
        }
        return findAppByUuid(id)
    }

    open fun findAppByClientId(clientId: String): ApplicationEntity? = runWithoutTenantFilter {
        // 跨租户：OAuth client_id 全局唯一查询
        dsl.select(*appAllFields)
            .from(appTable)
            .where(appT.CLIENT_ID.eq(clientId))
            .and(appT.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapApp)
    }

    open fun findAppByName(tenantId: Long, name: String): ApplicationEntity? {
        return dsl.select(*appAllFields)
            .from(appTable)
            .where(appT.TENANT_ID.eq(tenantId))
            .and(appT.NAME.eq(name))
            .and(appT.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapApp)
    }

    /**
     * 批量按 id 查询未软删的应用，且强制按租户隔离。
     *
     * 用于用户端应用面板：先由 [net.uiam.authn.service.AppVisibilityService]
     * 算出可见应用 id 集合，再以此方法拉取应用详情。仅返回 `tenant_id = tenantId`
     * 且 `deleted_at IS NULL` 的应用，与 [pageAppsByTenant] / [listActiveApps] 的过滤一致。
     *
     * 注意：可见性策略表（authn_app_access_policies）本身已按 tenant_id 隔离，因此传入的
     * [ids] 在正常流程下不会跨租户。但显式按 `tenant_id` 再过滤是一道防御性硬边界——
     * 即便上层将来误传入跨租户 id，也不会泄漏，避免依赖隐式不变量。
     */
    open fun findAppsByIds(tenantId: Long, ids: Collection<Long>): List<ApplicationEntity> {
        if (ids.isEmpty()) return emptyList()
        return dsl.select(*appAllFields)
            .from(appTable)
            .where(appT.TENANT_ID.eq(tenantId))
            .and(appT.ID.`in`(ids))
            .and(appT.DELETED_AT.isNull)
            .fetch(::mapApp)
    }

    open fun findAppByClientIdAsLong(clientId: String): ApplicationEntity? = runWithoutTenantFilter {
        // 跨租户：OAuth client_id 全局唯一查询
        val numericId = clientId.toLongOrNull() ?: return@runWithoutTenantFilter null
        dsl.select(*appAllFields)
            .from(appTable)
            .where(appT.ID.eq(numericId))
            .and(appT.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapApp)
    }

    /**
     * 租户未软删应用计数（integration-scenarios 029：配额统计口径，deleted_at IS NULL）。
     */
    open fun countActiveApplicationsByTenant(tenantId: Long): Int {
        return dsl.selectCount()
            .from(appTable)
            .where(appT.TENANT_ID.eq(tenantId))
            .and(appT.DELETED_AT.isNull)
            .fetchOne(0, Long::class.java)?.toInt() ?: 0
    }

    open fun pageAppsByTenant(tenantId: Long, pageNum: Long, pageSize: Long): PageResult<ApplicationEntity> {
        val condition: Condition = appT.TENANT_ID.eq(tenantId).and(appT.DELETED_AT.isNull)
        return dsl.pageSelect(appTable, condition, appT.CREATED_AT.desc(), pageNum, pageSize, ::mapApp, *appAllFields)
    }

    /**
     * 租户应用列表（统一查询标准入口，/admv1/applications）。
     *
     * 基线谓词（tenant + 软删）在仓储层强制追加，[extraCondition] 是
     * ApplicationRsqlFilterAdapter 编译产物（filter/q），二者 AND——租户边界不可被查询语言覆盖。
     * 排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageAppsByTenantFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<ApplicationEntity> {
        var condition: Condition = appT.TENANT_ID.eq(tenantId).and(appT.DELETED_AT.isNull)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(appTable, condition, orderBy, pageNum, pageSize, ::mapApp, *appAllFields)
    }

    /**
     * 列出全部未软删应用的内部 id（用于 OAuth2 客户端全量加载）。
     */
    open fun listAllAppIds(): List<Long> = runWithoutTenantFilter {
        // 跨租户：OAuth2 客户端启动期全量加载
        dsl.select(appT.ID)
            .from(appTable)
            .where(appT.DELETED_AT.isNull)
            .fetch(appT.ID)
    }

    open fun listActiveApps(): List<ApplicationEntity> = runWithoutTenantFilter {
        // 跨租户：全局活跃应用枚举
        dsl.select(*appAllFields)
            .from(appTable)
            .where(appT.STATUS.eq(1.toShort()))
            .and(appT.DELETED_AT.isNull)
            .fetch(::mapApp)
    }

    open fun findTenantDefaultLoginApp(tenantId: Long, tenantCode: String?): ApplicationEntity? {
        // 1. 尝试查找租户专属登录应用
        if (tenantCode != null) {
            val loginClientCode = "${tenantCode}-login-client"
            val tenantApp = dsl.select(*appAllFields)
                .from(appTable)
                .where(appT.TENANT_ID.eq(tenantId))
                .and(appT.CLIENT_ID.eq(loginClientCode))
                .and(appT.STATUS.eq(1.toShort()))
                .and(appT.DELETED_AT.isNull)
                .limit(1)
                .fetchOne(::mapApp)
            if (tenantApp != null) return tenantApp
        }

        // 2. 回退到系统默认登录客户端
        return dsl.select(*appAllFields)
            .from(appTable)
            .where(appT.TENANT_ID.eq(1L))
            .and(appT.CLIENT_ID.eq("system-login-client"))
            .and(appT.STATUS.eq(1.toShort()))
            .and(appT.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapApp)
    }

    open fun insertApp(entity: ApplicationEntity): Int {
        prepareAppForInsert(entity)
        return dsl.insertInto(appTable)
            .set(appT.ID, entity.id)
            .set(appT.UUID, entity.uuid)
            .set(appT.TENANT_ID, entity.tenantId)
            .set(appT.CLIENT_ID, entity.clientId)
            .set(appT.NAME, entity.name)
            .set(appT.CLIENT_NAME, entity.clientName)
            .set(appT.CLIENT_SECRET_ENCRYPTED, entity.secret)
            .set(appT.DESCRIPTION, entity.description)
            .set(appT.TYPE, entity.type)
            .set(appT.OIDC_CLIENT_METADATA, entity.oidcClientMetadata)
            .set(appT.CUSTOM_CLIENT_METADATA, entity.customClientMetadata)
            .set(appT.PROTECTED_APP_METADATA, entity.protectedAppMetadata)
            .set(appT.CUSTOM_DATA, entity.customData)
            .set(appT.IS_THIRD_PARTY, entity.isThirdParty)
            .set(appT.IS_S2S_ENABLED, entity.isS2sEnabled)
            .set(appT.AUTHENTICATION_METHOD, entity.authenticationMethod)
            .set(appT.REGISTRATION_SOURCE, entity.registrationSource)
            .set(appT.REGISTRATION_TOKEN_UUID, entity.registrationTokenUuid)
            .set(appT.REQUIRE_PROOF_KEY, entity.requireProofKey)
            .set(appT.REQUIRE_CONSENT, entity.requireConsent)
            .set(appT.REUSE_REFRESH_TOKENS, entity.reuseRefreshTokens)
            .set(appT.REDIRECT_URIS, entity.redirectUris)
            .set(appT.POST_LOGOUT_REDIRECT_URIS, entity.postLogoutRedirectUris)
            .set(appT.JWK_SET, entity.jwkSet)
            .set(appT.ALLOWED_SCOPES, entity.allowedScopes)
            .set(appT.MAX_PERMISSION_LEVEL, entity.maxPermissionLevel)
            .set(appT.ALLOWED_GRANT_TYPES, entity.allowedGrantTypes)
            .set(appT.CLIENT_CERT_FINGERPRINT, entity.clientCertFingerprint)
            .set(appT.ACCESS_TOKEN_VALIDITY, entity.accessTokenValidity)
            .set(appT.REFRESH_TOKEN_VALIDITY, entity.refreshTokenValidity)
            .set(appT.SUPPLIER_ID, entity.supplierId)
            .set(appT.STATUS, entity.status.toShort())
            .set(appT.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(appT.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(appT.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(appT.LOGO_URL, entity.logoUrl)
            .set(appT.HOME_URL, entity.homeUrl)
            .set(appT.PRIVACY_URL, entity.privacyUrl)
            .set(appT.TERMS_URL, entity.termsUrl)
            .set(appT.TAGS, entity.tags)
            .set(appT.DEFAULT_SPACE_CODE, entity.defaultSpaceCode)
            .set(appT.IS_CROSS_TENANT, entity.isCrossTenant)
            .set(appT.QR_CONFIRM_DEEP_LINK, entity.qrConfirmDeepLink)
            .set(appT.PROTOCOL, entity.protocol)
            .set(appT.TEMPLATE_CODE, entity.templateCode)
            .execute()
    }

    open fun updateApp(entity: ApplicationEntity): Int {
        return dsl.update(appTable)
            .set(appT.TENANT_ID, entity.tenantId)
            .set(appT.CLIENT_ID, entity.clientId)
            .set(appT.NAME, entity.name)
            .set(appT.CLIENT_NAME, entity.clientName)
            .set(appT.CLIENT_SECRET_ENCRYPTED, entity.secret)
            .set(appT.DESCRIPTION, entity.description)
            .set(appT.TYPE, entity.type)
            .set(appT.OIDC_CLIENT_METADATA, entity.oidcClientMetadata)
            .set(appT.CUSTOM_CLIENT_METADATA, entity.customClientMetadata)
            .set(appT.PROTECTED_APP_METADATA, entity.protectedAppMetadata)
            .set(appT.CUSTOM_DATA, entity.customData)
            .set(appT.IS_THIRD_PARTY, entity.isThirdParty)
            .set(appT.IS_S2S_ENABLED, entity.isS2sEnabled)
            .set(appT.AUTHENTICATION_METHOD, entity.authenticationMethod)
            .set(appT.REGISTRATION_SOURCE, entity.registrationSource)
            .set(appT.REGISTRATION_TOKEN_UUID, entity.registrationTokenUuid)
            .set(appT.REQUIRE_PROOF_KEY, entity.requireProofKey)
            .set(appT.REQUIRE_CONSENT, entity.requireConsent)
            .set(appT.REUSE_REFRESH_TOKENS, entity.reuseRefreshTokens)
            .set(appT.REDIRECT_URIS, entity.redirectUris)
            .set(appT.POST_LOGOUT_REDIRECT_URIS, entity.postLogoutRedirectUris)
            .set(appT.JWK_SET, entity.jwkSet)
            .set(appT.ALLOWED_SCOPES, entity.allowedScopes)
            .set(appT.MAX_PERMISSION_LEVEL, entity.maxPermissionLevel)
            .set(appT.ALLOWED_GRANT_TYPES, entity.allowedGrantTypes)
            .set(appT.CLIENT_CERT_FINGERPRINT, entity.clientCertFingerprint)
            .set(appT.ACCESS_TOKEN_VALIDITY, entity.accessTokenValidity)
            .set(appT.REFRESH_TOKEN_VALIDITY, entity.refreshTokenValidity)
            .set(appT.SUPPLIER_ID, entity.supplierId)
            .set(appT.STATUS, entity.status.toShort())
            .set(appT.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(appT.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(appT.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(appT.LOGO_URL, entity.logoUrl)
            .set(appT.HOME_URL, entity.homeUrl)
            .set(appT.PRIVACY_URL, entity.privacyUrl)
            .set(appT.TERMS_URL, entity.termsUrl)
            .set(appT.TAGS, entity.tags)
            .set(appT.DEFAULT_SPACE_CODE, entity.defaultSpaceCode)
            .set(appT.IS_CROSS_TENANT, entity.isCrossTenant)
            .set(appT.QR_CONFIRM_DEEP_LINK, entity.qrConfirmDeepLink)
            .set(appT.PROTOCOL, entity.protocol)
            .set(appT.TEMPLATE_CODE, entity.templateCode)
            .where(appT.ID.eq(entity.id).andTenantIdIfScoped(appT))
            .execute()
    }

    open fun softDeleteApp(id: Long): Int {
        return dsl.update(appTable)
            .set(appT.DELETED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(appT.ID.eq(id).andTenantIdIfScoped(appT))
            .execute()
    }

    // ================================ Service Account Lookup ================================

    /**
     * 通过 OAuth2 client_id 查找 Service Account 的 membership_id
     */
    open fun findServiceAccountMembershipIdByClientId(clientId: String): Long? = runWithoutTenantFilter {
        // 跨租户：服务账号按 client_id 解析
        // identity_memberships 的类型安全表 IdentityMemberships 由 :uiam-jooq 生成，此处以别名 im 参与 JOIN。
        val im = net.uiam.db.tables.IdentityMemberships.IDENTITY_MEMBERSHIPS.`as`("im")

        dsl.select(im.ID)
            .from(im)
            .join(appTable).on(appT.ID.eq(im.APPLICATION_ID))
            .where(appT.CLIENT_ID.eq(clientId))
            .and(im.MEMBER_TYPE.`in`(net.uiam.core.domain.entity.MembershipEntity.MACHINE_MEMBER_TYPES))
            .and(im.STATUS.eq(1))
            .and(im.DELETED_AT.isNull)
            .fetchOne(im.ID)
    }

    // ================================ Application Key CRUD ================================

    open fun findActiveKey(appId: Long): ApplicationKeyEntity? {
        return dsl.select(*keyAllFields)
            .from(keyTable)
            .where(keyT.APP_ID.eq(appId))
            .and(keyT.USE_STATUS.eq(ApplicationKeyEntity.KeyStatus.ACTIVE.value))
            .and(keyT.DELETED_AT.isNull)
            .orderBy(keyT.PRIORITY.desc())
            .limit(1)
            .fetchOne(::mapKey)
    }

    open fun findVisibleKeys(appId: Long): List<ApplicationKeyEntity> {
        return dsl.select(*keyAllFields)
            .from(keyTable)
            .where(keyT.APP_ID.eq(appId))
            .and(keyT.USE_STATUS.`in`(
                ApplicationKeyEntity.KeyStatus.ACTIVE.value,
                ApplicationKeyEntity.KeyStatus.PASSIVE.value,
                ApplicationKeyEntity.KeyStatus.FUTURE.value
            ))
            .and(keyT.DELETED_AT.isNull)
            .orderBy(keyT.USE_STATUS.asc(), keyT.PRIORITY.asc())
            .fetch(::mapKey)
    }

    open fun findObsoleteKeys(appId: Long, now: Instant): List<ApplicationKeyEntity> {
        return dsl.select(*keyAllFields)
            .from(keyTable)
            .where(keyT.APP_ID.eq(appId))
            .and(keyT.USE_STATUS.eq(ApplicationKeyEntity.KeyStatus.OBSOLETE.value))
            .and(keyT.EXPIRED_AT.lt(toLocalDateTime(now)))
            .and(keyT.DELETED_AT.isNull)
            .orderBy(keyT.EXPIRED_AT.asc())
            .fetch(::mapKey)
    }

    open fun findKeyByAppIdAndKid(appId: Long, kid: String): ApplicationKeyEntity? {
        return dsl.select(*keyAllFields)
            .from(keyTable)
            .where(keyT.APP_ID.eq(appId))
            .and(keyT.KID.eq(kid))
            .and(keyT.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapKey)
    }

    open fun insertKey(entity: ApplicationKeyEntity): Int {
        prepareKeyForInsert(entity)
        return dsl.insertInto(keyTable)
            .set(keyT.ID, entity.id)
            .set(keyT.UUID, entity.uuid)
            .set(keyT.APP_ID, entity.appId)
            .set(keyT.KID, entity.kid)
            .set(keyT.PRIVATE_KEY_ENCRYPTED, entity.privateKeyEncrypted)
            .set(keyT.PUBLIC_KEY, entity.publicKey)
            .set(keyT.ALGORITHM, entity.algorithm)
            .set(keyT.USE_STATUS, entity.useStatus)
            .set(keyT.PRIORITY, entity.priority)
            .set(keyT.KEY_TYPE, entity.keyType)
            .set(keyT.ROTATION_ENABLED, entity.rotationEnabled)
            .set(keyT.ROTATION_PERIOD_DAYS, entity.rotationPeriodDays)
            .set(keyT.ACTIVATED_AT, toLocalDateTime(entity.activatedAt))
            .set(keyT.RETIRED_AT, toLocalDateTime(entity.retiredAt))
            .set(keyT.EXPIRED_AT, toLocalDateTime(entity.expiredAt))
            .set(keyT.CREATED_BY, entity.createdBy)
            .set(keyT.UPDATED_BY, entity.updatedBy)
            .set(keyT.DELETED_BY, entity.deletedBy)
            .set(keyT.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(keyT.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(keyT.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .execute()
    }

    open fun softDeleteKey(id: Long): Int {
        return dsl.update(keyTable)
            .set(keyT.DELETED_AT, toLocalDateTime(Instant.now()))
            .where(keyT.ID.eq(id))
            .execute()
    }

    open fun listAllKeys(): List<ApplicationKeyEntity> {
        return dsl.select(*keyAllFields)
            .from(keyTable)
            .fetch(::mapKey)
    }

    open fun hardDeleteKey(id: Long): Int {
        return dsl.deleteFrom(keyTable)
            .where(keyT.ID.eq(id))
            .execute()
    }

    open fun softDeleteKeysByIds(ids: List<Long>): Int {
        if (ids.isEmpty()) return 0
        return dsl.update(keyTable)
            .set(keyT.DELETED_AT, toLocalDateTime(Instant.now()))
            .where(keyT.ID.`in`(ids))
            .execute()
    }

    // ================================ Application Space Binding CRUD ================================

    open fun findSpaceBinding(applicationId: Long, spaceId: Long): ApplicationSpaceEntity? {
        return dsl.select(*spaceAllFields)
            .from(spaceTable)
            .where(spaceT.APPLICATION_ID.eq(applicationId).andTenantScoped(spaceT))
            .and(spaceT.SPACE_ID.eq(spaceId))
            .limit(1)
            .fetchOne(::mapSpaceBinding)
    }

    open fun listActiveSpaceBindings(applicationId: Long): List<ApplicationSpaceEntity> {
        // 旧代码此处按 expires_at 过滤，但 authn_app_space_bindings 表无该列（schema 漏定义），
        // 改为返回所有未软删的绑定（与现有 schema 一致）。
        return dsl.select(*spaceAllFields)
            .from(spaceTable)
            .where(spaceT.APPLICATION_ID.eq(applicationId).andTenantScoped(spaceT))
            .and(spaceT.DELETED_AT.isNull)
            .fetch(::mapSpaceBinding)
    }

    open fun listSpaceBindingsBySpace(spaceId: Long): List<ApplicationSpaceEntity> {
        return dsl.select(*spaceAllFields)
            .from(spaceTable)
            .where(spaceT.SPACE_ID.eq(spaceId).andTenantScoped(spaceT))
            .and(spaceT.DELETED_AT.isNull)
            .fetch(::mapSpaceBinding)
    }

    open fun countSpaceBinding(applicationId: Long, spaceId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(spaceTable)
                .where(spaceT.APPLICATION_ID.eq(applicationId).andTenantScoped(spaceT))
                .and(spaceT.SPACE_ID.eq(spaceId))
                .and(spaceT.DELETED_AT.isNull)
        )
    }

    open fun insertSpaceBinding(entity: ApplicationSpaceEntity): Int {
        prepareSpaceBindingForInsert(entity)
        // 注意：permissions / expiresAt 在实体中存在，但 authn_app_space_bindings 表无对应列，故不持久化。
        // updated_at 列 NOT NULL 且无默认值（PG 实锤），实体无该字段，落 now()（与 updateSpaceBinding 一致）。
        return dsl.insertInto(spaceTable)
            .set(spaceT.ID, entity.id)
            .set(spaceT.UUID, entity.uuid)
            .set(spaceT.TENANT_ID, entity.tenantId)
            .set(spaceT.APPLICATION_ID, entity.applicationId)
            .set(spaceT.SPACE_ID, entity.spaceId)
            .set(spaceT.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(spaceT.CREATED_BY, entity.createdBy)
            .set(spaceT.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .execute()
    }

    open fun updateSpaceBinding(entity: ApplicationSpaceEntity): Int {
        // permissions / expiresAt 列在表中不存在；此处无业务列可更新，update 为 no-op 占位（保留方法签名兼容性）。
        return dsl.update(spaceTable)
            .set(spaceT.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(spaceT.ID.eq(entity.id).andTenantScoped(spaceT))
            .execute()
    }

    open fun deleteSpaceBinding(applicationId: Long, spaceId: Long): Int {
        return dsl.deleteFrom(spaceTable)
            .where(spaceT.APPLICATION_ID.eq(applicationId).andTenantScoped(spaceT))
            .and(spaceT.SPACE_ID.eq(spaceId))
            .execute()
    }

    open fun deleteAllSpaceBindings(applicationId: Long): Int {
        return dsl.deleteFrom(spaceTable)
            .where(spaceT.APPLICATION_ID.eq(applicationId).andTenantScoped(spaceT))
            .execute()
    }

    open fun deleteExpiredSpaceBindings(): Int {
        // 旧代码按 expires_at 删除过期绑定，该列不存在；保留方法签名但当前 schema 无过期概念，返回 0。
        return 0
    }

    // ================================ Private Helpers ================================

    private fun prepareAppForInsert(entity: ApplicationEntity) {
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        val now = OffsetDateTime.now()
        if (entity.createdAt == null) {
            entity.createdAt = now
        }
        if (entity.updatedAt == null) {
            entity.updatedAt = entity.createdAt ?: now
        }
    }

    private fun prepareKeyForInsert(entity: ApplicationKeyEntity) {
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        val now = Instant.now()
        if (entity.createdAt == null) {
            entity.createdAt = now
        }
        if (entity.updatedAt == null) {
            entity.updatedAt = now
        }
    }

    private fun prepareSpaceBindingForInsert(entity: ApplicationSpaceEntity) {
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
    }

    private fun mapApp(record: Record): ApplicationEntity {
        return ApplicationEntity(
            id = record.get(appT.ID),
            uuid = record.get(appT.UUID),
            tenantId = record.get(appT.TENANT_ID),
            clientId = record.get(appT.CLIENT_ID),
            name = record.get(appT.NAME),
            clientName = record.get(appT.CLIENT_NAME),
            secret = record.get(appT.CLIENT_SECRET_ENCRYPTED),
            description = record.get(appT.DESCRIPTION),
            type = record.get(appT.TYPE),
            oidcClientMetadata = record.get(appT.OIDC_CLIENT_METADATA),
            customClientMetadata = record.get(appT.CUSTOM_CLIENT_METADATA),
            protectedAppMetadata = record.get(appT.PROTECTED_APP_METADATA),
            customData = record.get(appT.CUSTOM_DATA),
            isThirdParty = record.get(appT.IS_THIRD_PARTY) ?: false,
            isS2sEnabled = record.get(appT.IS_S2S_ENABLED) ?: false,
            authenticationMethod = record.get(appT.AUTHENTICATION_METHOD),
            registrationSource = record.get(appT.REGISTRATION_SOURCE) ?: "admin",
            registrationTokenUuid = record.get(appT.REGISTRATION_TOKEN_UUID),
            requireProofKey = record.get(appT.REQUIRE_PROOF_KEY) ?: false,
            requireConsent = record.get(appT.REQUIRE_CONSENT) ?: false,
            reuseRefreshTokens = record.get(appT.REUSE_REFRESH_TOKENS) ?: false,
            redirectUris = record.get(appT.REDIRECT_URIS),
            postLogoutRedirectUris = record.get(appT.POST_LOGOUT_REDIRECT_URIS),
            jwkSet = record.get(appT.JWK_SET),
            allowedScopes = record.get(appT.ALLOWED_SCOPES),
            maxPermissionLevel = record.get(appT.MAX_PERMISSION_LEVEL),
            allowedGrantTypes = record.get(appT.ALLOWED_GRANT_TYPES),
            clientCertFingerprint = record.get(appT.CLIENT_CERT_FINGERPRINT),
            accessTokenValidity = record.get(appT.ACCESS_TOKEN_VALIDITY) ?: 3600,
            refreshTokenValidity = record.get(appT.REFRESH_TOKEN_VALIDITY) ?: 2592000,
            supplierId = record.get(appT.SUPPLIER_ID),
            status = record.get(appT.STATUS)?.toInt() ?: 1,
            deletedAt = record.get(appT.DELETED_AT)?.let(::toOffsetDateTime),
            createdAt = record.get(appT.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(appT.UPDATED_AT)?.let(::toOffsetDateTime),
            logoUrl = record.get(appT.LOGO_URL),
            homeUrl = record.get(appT.HOME_URL),
            privacyUrl = record.get(appT.PRIVACY_URL),
            termsUrl = record.get(appT.TERMS_URL),
            tags = record.get(appT.TAGS),
            defaultSpaceCode = record.get(appT.DEFAULT_SPACE_CODE),
            isCrossTenant = record.get(appT.IS_CROSS_TENANT) ?: false,
            qrConfirmDeepLink = record.get(appT.QR_CONFIRM_DEEP_LINK),
            protocol = record.get(appT.PROTOCOL) ?: "OIDC",
            templateCode = record.get(appT.TEMPLATE_CODE)
        )
    }

    @Suppress("UNCHECKED_CAST")
    private fun mapKey(record: Record): ApplicationKeyEntity {
        return ApplicationKeyEntity(
            id = record.get(keyT.ID),
            uuid = record.get(keyT.UUID),
            appId = record.get(keyT.APP_ID),
            kid = record.get(keyT.KID) ?: "",
            privateKeyEncrypted = record.get(keyT.PRIVATE_KEY_ENCRYPTED) ?: "",
            publicKey = record.get(keyT.PUBLIC_KEY) ?: "",
            algorithm = record.get(keyT.ALGORITHM) ?: "RS256",
            useStatus = record.get(keyT.USE_STATUS) ?: ApplicationKeyEntity.KeyStatus.ACTIVE.value,
            priority = record.get(keyT.PRIORITY) ?: 100,
            keyType = record.get(keyT.KEY_TYPE) ?: ApplicationKeyEntity.KeyType.AUTO.value,
            rotationEnabled = record.get(keyT.ROTATION_ENABLED) ?: 0,
            rotationPeriodDays = record.get(keyT.ROTATION_PERIOD_DAYS) ?: 30,
            activatedAt = record.get(keyT.ACTIVATED_AT)?.let(::toInstant),
            retiredAt = record.get(keyT.RETIRED_AT)?.let(::toInstant),
            expiredAt = record.get(keyT.EXPIRED_AT)?.let(::toInstant),
            createdBy = record.get(keyT.CREATED_BY),
            updatedBy = record.get(keyT.UPDATED_BY),
            deletedBy = record.get(keyT.DELETED_BY),
            createdAt = record.get(keyT.CREATED_AT)?.let(::toInstant),
            updatedAt = record.get(keyT.UPDATED_AT)?.let(::toInstant),
            deletedAt = record.get(keyT.DELETED_AT)?.let(::toInstant)
        )
    }

    private fun mapSpaceBinding(record: Record): ApplicationSpaceEntity {
        // permissions / expiresAt 列在 authn_app_space_bindings 表中不存在，故实体字段保持 null。
        return ApplicationSpaceEntity(
            id = record.get(spaceT.ID),
            uuid = record.get(spaceT.UUID),
            tenantId = record.get(spaceT.TENANT_ID),
            applicationId = record.get(spaceT.APPLICATION_ID),
            spaceId = record.get(spaceT.SPACE_ID),
            permissions = null,
            createdAt = record.get(spaceT.CREATED_AT)?.let(::toOffsetDateTime),
            createdBy = record.get(spaceT.CREATED_BY),
            expiresAt = null
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }

    private fun toInstant(value: LocalDateTime): Instant {
        return value.toInstant(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(instant: Instant?): LocalDateTime? {
        return instant?.atOffset(ZoneOffset.UTC)?.toLocalDateTime()
    }
}
