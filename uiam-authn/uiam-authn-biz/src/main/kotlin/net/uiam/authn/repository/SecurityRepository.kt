package net.uiam.authn.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.authn.domain.entity.MfaCredentialEntity
import net.uiam.authn.domain.entity.WebAuthnChallengeEntity
import net.uiam.authn.domain.entity.WebAuthnCredentialEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.SecurityMfaCredentials
import net.uiam.db.tables.SecurityWebauthnChallenges
import net.uiam.db.tables.SecurityWebauthnCredentials
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class SecurityRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // ================================ security_mfa_credentials ================================

    private val mfaT = SecurityMfaCredentials.SECURITY_MFA_CREDENTIALS
    private val mfaTable = mfaT
    private val mfaAllFields = mfaT.fields()

    // ================================ security_webauthn_challenges ================================

    private val challengeT = SecurityWebauthnChallenges.SECURITY_WEBAUTHN_CHALLENGES
    private val challengeTable = challengeT
    private val challengeAllFields = challengeT.fields()

    // ================================ security_webauthn_credentials ================================

    private val webauthnT = SecurityWebauthnCredentials.SECURITY_WEBAUTHN_CREDENTIALS
    private val webauthnTable = webauthnT
    private val webauthnAllFields = webauthnT.fields()

    // ================================ MFA CRUD ================================

    open fun findMfaById(id: Long): MfaCredentialEntity? {
        return dsl.select(*mfaAllFields)
            .from(mfaTable)
            .where(mfaT.ID.eq(id))
            .limit(1)
            .fetchOne(::mapMfa)
    }

    open fun findMfaByUuid(uuid: String): MfaCredentialEntity? {
        return dsl.select(*mfaAllFields)
            .from(mfaTable)
            .where(mfaT.UUID.eq(uuid))
            .limit(1)
            .fetchOne(::mapMfa)
    }

    open fun findMfaByUserIdAndType(userId: Long, type: String): MfaCredentialEntity? {
        return dsl.select(*mfaAllFields)
            .from(mfaTable)
            .where(mfaT.USER_ID.eq(userId))
            .and(mfaT.TYPE.eq(type))
            .and(mfaT.IS_ENABLED.eq(true))
            .limit(1)
            .fetchOne(::mapMfa)
    }

    /**
     * 查找用户的已启用且已验证的 MFA 凭证（用于 TOTP 验证）
     */
    open fun findMfaByUserIdAndTypeEnabledVerified(userId: Long, type: String): MfaCredentialEntity? {
        return dsl.select(*mfaAllFields)
            .from(mfaTable)
            .where(mfaT.USER_ID.eq(userId))
            .and(mfaT.TYPE.eq(type))
            .and(mfaT.IS_ENABLED.eq(true))
            .and(mfaT.IS_VERIFIED.eq(true))
            .limit(1)
            .fetchOne(::mapMfa)
    }

    /**
     * 查找用户指定类型的最新一条 MFA 凭证（用于 SMS/Email 验证码验证）
     */
    open fun findLatestMfaByUserIdAndType(userId: Long, type: String): MfaCredentialEntity? {
        return dsl.select(*mfaAllFields)
            .from(mfaTable)
            .where(mfaT.USER_ID.eq(userId))
            .and(mfaT.TYPE.eq(type))
            .orderBy(mfaT.CREATED_AT.desc())
            .limit(1)
            .fetchOne(::mapMfa)
    }

    open fun listMfaByUserId(userId: Long): List<MfaCredentialEntity> {
        return dsl.select(*mfaAllFields)
            .from(mfaTable)
            .where(mfaT.USER_ID.eq(userId))
            .and(mfaT.IS_ENABLED.eq(true))
            .fetch(::mapMfa)
    }

    /**
     * 列出用户所有 MFA 凭证（不过滤 is_enabled，按 created_at 降序）
     */
    open fun listAllMfaByUserId(userId: Long): List<MfaCredentialEntity> {
        return dsl.select(*mfaAllFields)
            .from(mfaTable)
            .where(mfaT.USER_ID.eq(userId))
            .orderBy(mfaT.CREATED_AT.desc())
            .fetch(::mapMfa)
    }

    /**
     * 统计用户已启用且已验证的 MFA 凭证数量
     */
    open fun countEnabledVerifiedMfa(userId: Long): Long {
        return dsl.fetchCount(
            dsl.selectOne().from(mfaTable)
                .where(mfaT.USER_ID.eq(userId))
                .and(mfaT.IS_ENABLED.eq(true))
                .and(mfaT.IS_VERIFIED.eq(true))
        ).toLong()
    }

    /**
     * 统计用户在指定时间之后创建的特定类型 MFA 凭证数量（频率限制检查）
     */
    open fun countMfaRateLimit(userId: Long, types: List<String>, since: OffsetDateTime): Long {
        val condition: Condition = mfaT.USER_ID.eq(userId)
            .and(mfaT.TYPE.`in`(types))
            .and(mfaT.CREATED_AT.ge(toLocalDateTime(since)))
        return dsl.fetchCount(
            dsl.selectOne().from(mfaTable).where(condition)
        ).toLong()
    }

    /**
     * 禁用用户所有 MFA 凭证
     */
    open fun disableAllMfaByUserId(userId: Long): Int {
        return dsl.update(mfaTable)
            .set(mfaT.IS_ENABLED, false)
            .set(mfaT.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(mfaT.USER_ID.eq(userId))
            .execute()
    }

    open fun insertMfa(entity: MfaCredentialEntity): Int {
        prepareMfaForInsert(entity)
        return dsl.insertInto(mfaTable)
            .set(mfaT.ID, entity.id)
            .set(mfaT.UUID, entity.uuid)
            .set(mfaT.TENANT_ID, entity.tenantId)
            .set(mfaT.USER_ID, entity.userId)
            .set(mfaT.TYPE, entity.type)
            .set(mfaT.SECRET, entity.secret)
            .set(mfaT.IS_ENABLED, entity.isEnabled)
            .set(mfaT.IS_VERIFIED, entity.isVerified)
            .set(mfaT.VERIFIED_AT, toLocalDateTime(entity.verifiedAt))
            .set(mfaT.LAST_USED_AT, toLocalDateTime(entity.lastUsedAt))
            .set(mfaT.BACKUP_CODES, entity.backupCodes)
            .set(mfaT.NAME, entity.name)
            .set(mfaT.DEVICE_INFO, entity.deviceInfo)
            .set(mfaT.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(mfaT.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun updateMfa(entity: MfaCredentialEntity): Int {
        return dsl.update(mfaTable)
            .set(mfaT.SECRET, entity.secret)
            .set(mfaT.IS_ENABLED, entity.isEnabled)
            .set(mfaT.IS_VERIFIED, entity.isVerified)
            .set(mfaT.VERIFIED_AT, toLocalDateTime(entity.verifiedAt))
            .set(mfaT.LAST_USED_AT, toLocalDateTime(entity.lastUsedAt))
            .set(mfaT.BACKUP_CODES, entity.backupCodes)
            .set(mfaT.NAME, entity.name)
            .set(mfaT.DEVICE_INFO, entity.deviceInfo)
            .set(mfaT.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(mfaT.ID.eq(entity.id))
            .execute()
    }

    // ================================ WebAuthn Challenge CRUD ================================

    open fun findChallengeByUuid(uuid: String): WebAuthnChallengeEntity? {
        return dsl.select(*challengeAllFields)
            .from(challengeTable)
            .where(challengeT.UUID.eq(uuid))
            .limit(1)
            .fetchOne(::mapChallenge)
    }

    open fun findActiveChallengeByUserId(userId: Long): WebAuthnChallengeEntity? {
        return dsl.select(*challengeAllFields)
            .from(challengeTable)
            .where(challengeT.USER_ID.eq(userId))
            .and(challengeT.EXPIRES_AT.gt(toLocalDateTime(OffsetDateTime.now())))
            .orderBy(challengeT.CREATED_AT.desc())
            .limit(1)
            .fetchOne(::mapChallenge)
    }

    /**
     * 按挑战值精确查找未过期挑战（task-10 修正：挑战绑定语义为"服务端签发的挑战串精确等值匹配"，
     * 挑战值是服务端生成的 256-bit 随机数，等值查找即完成归属校验，不再做 USER_ID 前缀 LIKE）。
     */
    open fun findActiveChallengeByChallenge(challenge: String): WebAuthnChallengeEntity? {
        return dsl.select(*challengeAllFields)
            .from(challengeTable)
            .where(challengeT.CHALLENGE.eq(challenge))
            .and(challengeT.EXPIRES_AT.gt(toLocalDateTime(OffsetDateTime.now())))
            .orderBy(challengeT.CREATED_AT.desc())
            .limit(1)
            .fetchOne(::mapChallenge)
    }

    /**
     * 原子消费挑战：仅当挑战存在且未过期时删除，返回受影响行数。
     * task-10：挑战单次消费 —— 登录/注册验证前先消费，重放或并发第二次使用必得 0 行而拒绝。
     */
    open fun consumeChallengeByValue(challenge: String): Int {
        return dsl.deleteFrom(challengeTable)
            .where(challengeT.CHALLENGE.eq(challenge))
            .and(challengeT.EXPIRES_AT.gt(toLocalDateTime(OffsetDateTime.now())))
            .execute()
    }

    open fun insertChallenge(entity: WebAuthnChallengeEntity): Int {
        prepareChallengeForInsert(entity)
        return dsl.insertInto(challengeTable)
            .set(challengeT.ID, entity.id)
            .set(challengeT.UUID, entity.uuid)
            .set(challengeT.TENANT_ID, entity.tenantId)
            .set(challengeT.CHALLENGE, entity.challenge)
            .set(challengeT.USER_ID, entity.userId)
            .set(challengeT.USER_VERIFICATION, entity.userVerification)
            .set(challengeT.TIMEOUT_SECONDS, entity.timeoutSeconds)
            .set(challengeT.EXPIRES_AT, toLocalDateTime(entity.expiresAt))
            .set(challengeT.CREATED_AT, toLocalDateTime(entity.createdAt))
            .execute()
    }

    open fun deleteChallengeById(id: Long): Int {
        return dsl.deleteFrom(challengeTable)
            .where(challengeT.ID.eq(id))
            .execute()
    }

    // ================================ WebAuthn Credential CRUD ================================

    open fun findWebAuthnById(id: Long): WebAuthnCredentialEntity? {
        return dsl.select(*webauthnAllFields)
            .from(webauthnTable)
            .where(webauthnT.ID.eq(id))
            .limit(1)
            .fetchOne(::mapWebAuthn)
    }

    open fun findWebAuthnByCredentialId(credentialId: String): WebAuthnCredentialEntity? {
        return dsl.select(*webauthnAllFields)
            .from(webauthnTable)
            .where(webauthnT.CREDENTIAL_ID.eq(credentialId))
            .limit(1)
            .fetchOne(::mapWebAuthn)
    }

    open fun listWebAuthnByUserId(userId: Long): List<WebAuthnCredentialEntity> {
        return dsl.select(*webauthnAllFields)
            .from(webauthnTable)
            .where(webauthnT.USER_ID.eq(userId))
            .fetch(::mapWebAuthn)
    }

    /**
     * 列出用户的 WebAuthn 凭证，按 lastUsedAt 降序排列
     */
    open fun listWebAuthnByUserIdOrdered(userId: Long): List<WebAuthnCredentialEntity> {
        return dsl.select(*webauthnAllFields)
            .from(webauthnTable)
            .where(webauthnT.USER_ID.eq(userId))
            .orderBy(webauthnT.LAST_USED_AT.desc())
            .fetch(::mapWebAuthn)
    }

    /**
     * 统计用户的 WebAuthn 凭证数量
     */
    open fun countWebAuthnByUserId(userId: Long): Long {
        return dsl.fetchCount(
            dsl.selectOne().from(webauthnTable)
                .where(webauthnT.USER_ID.eq(userId))
        ).toLong()
    }

    open fun insertWebAuthn(entity: WebAuthnCredentialEntity): Int {
        prepareWebAuthnForInsert(entity)
        return dsl.insertInto(webauthnTable)
            .set(webauthnT.ID, entity.id)
            .set(webauthnT.UUID, entity.uuid)
            .set(webauthnT.TENANT_ID, entity.tenantId)
            .set(webauthnT.USER_ID, entity.userId)
            .set(webauthnT.CREDENTIAL_ID, entity.credentialId)
            .set(webauthnT.PUBLIC_KEY, entity.publicKey)
            .set(webauthnT.TYPE, entity.type)
            .set(webauthnT.TRANSPORTS, entity.transports)
            .set(webauthnT.ATTESTATION_TYPE, entity.attestationType)
            .set(webauthnT.AAGUID, entity.aaguid)
            .set(webauthnT.SIGN_COUNT, entity.signCount)
            .set(webauthnT.USER_HANDLE, entity.userHandle)
            .set(webauthnT.DISPLAY_NAME, entity.displayName)
            .set(webauthnT.ICON_URL, entity.iconUrl)
            .set(webauthnT.IS_DISCOVERABLE, entity.isDiscoverable)
            .set(webauthnT.IS_BACKUP_ELIGIBLE, entity.isBackupEligible)
            .set(webauthnT.IS_BACKUP, entity.isBackup)
            .set(webauthnT.LAST_USED_AT, toLocalDateTime(entity.lastUsedAt))
            .set(webauthnT.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(webauthnT.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun updateWebAuthn(entity: WebAuthnCredentialEntity): Int {
        return dsl.update(webauthnTable)
            .set(webauthnT.SIGN_COUNT, entity.signCount)
            .set(webauthnT.LAST_USED_AT, toLocalDateTime(entity.lastUsedAt))
            .set(webauthnT.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(webauthnT.ID.eq(entity.id))
            .execute()
    }

    /**
     * 根据 userId 和 credentialId 更新 WebAuthn 凭证的显示名称
     */
    open fun updateWebAuthnDisplayName(userId: Long, credentialId: String, displayName: String): Int {
        return dsl.update(webauthnTable)
            .set(webauthnT.DISPLAY_NAME, displayName)
            .set(webauthnT.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(webauthnT.USER_ID.eq(userId))
            .and(webauthnT.CREDENTIAL_ID.eq(credentialId))
            .execute()
    }

    /**
     * 根据 userId 和 credentialId 删除 WebAuthn 凭证
     */
    open fun deleteWebAuthnByUserIdAndCredentialId(userId: Long, credentialId: String): Int {
        return dsl.deleteFrom(webauthnTable)
            .where(webauthnT.USER_ID.eq(userId))
            .and(webauthnT.CREDENTIAL_ID.eq(credentialId))
            .execute()
    }

    // ================================ Private Helpers ================================

    private fun prepareMfaForInsert(entity: MfaCredentialEntity) {
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        val now = OffsetDateTime.now()
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
    }

    private fun prepareChallengeForInsert(entity: WebAuthnChallengeEntity) {
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = OffsetDateTime.now()
    }

    private fun prepareWebAuthnForInsert(entity: WebAuthnCredentialEntity) {
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        val now = OffsetDateTime.now()
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
    }

    private fun mapMfa(record: Record): MfaCredentialEntity {
        return MfaCredentialEntity(
            id = record.get(mfaT.ID),
            uuid = record.get(mfaT.UUID),
            tenantId = record.get(mfaT.TENANT_ID),
            userId = record.get(mfaT.USER_ID),
            type = record.get(mfaT.TYPE),
            secret = record.get(mfaT.SECRET),
            isEnabled = record.get(mfaT.IS_ENABLED) ?: true,
            isVerified = record.get(mfaT.IS_VERIFIED) ?: false,
            verifiedAt = record.get(mfaT.VERIFIED_AT)?.let(::toOffsetDateTime),
            lastUsedAt = record.get(mfaT.LAST_USED_AT)?.let(::toOffsetDateTime),
            backupCodes = record.get(mfaT.BACKUP_CODES),
            name = record.get(mfaT.NAME),
            deviceInfo = record.get(mfaT.DEVICE_INFO),
            createdAt = record.get(mfaT.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(mfaT.UPDATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun mapChallenge(record: Record): WebAuthnChallengeEntity {
        return WebAuthnChallengeEntity(
            id = record.get(challengeT.ID),
            uuid = record.get(challengeT.UUID),
            tenantId = record.get(challengeT.TENANT_ID),
            challenge = record.get(challengeT.CHALLENGE),
            userId = record.get(challengeT.USER_ID),
            userVerification = record.get(challengeT.USER_VERIFICATION) ?: false,
            timeoutSeconds = record.get(challengeT.TIMEOUT_SECONDS) ?: 300,
            expiresAt = record.get(challengeT.EXPIRES_AT)?.let(::toOffsetDateTime),
            createdAt = record.get(challengeT.CREATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun mapWebAuthn(record: Record): WebAuthnCredentialEntity {
        return WebAuthnCredentialEntity(
            id = record.get(webauthnT.ID),
            uuid = record.get(webauthnT.UUID),
            tenantId = record.get(webauthnT.TENANT_ID),
            userId = record.get(webauthnT.USER_ID),
            credentialId = record.get(webauthnT.CREDENTIAL_ID),
            publicKey = record.get(webauthnT.PUBLIC_KEY),
            type = record.get(webauthnT.TYPE),
            transports = record.get(webauthnT.TRANSPORTS),
            attestationType = record.get(webauthnT.ATTESTATION_TYPE),
            aaguid = record.get(webauthnT.AAGUID),
            signCount = record.get(webauthnT.SIGN_COUNT) ?: 0L,
            userHandle = record.get(webauthnT.USER_HANDLE),
            displayName = record.get(webauthnT.DISPLAY_NAME),
            iconUrl = record.get(webauthnT.ICON_URL),
            isDiscoverable = record.get(webauthnT.IS_DISCOVERABLE) ?: false,
            isBackupEligible = record.get(webauthnT.IS_BACKUP_ELIGIBLE) ?: false,
            isBackup = record.get(webauthnT.IS_BACKUP) ?: false,
            lastUsedAt = record.get(webauthnT.LAST_USED_AT)?.let(::toOffsetDateTime),
            createdAt = record.get(webauthnT.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(webauthnT.UPDATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
