package net.uiam.core.repository

import net.uiam.core.crypto.UiamCryptoService
import net.uiam.core.domain.entity.IdentityEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.db.tables.IdentityIdentities
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 自然人身份仓储——手机号/邮箱的**加解密边界**（等保 P2，2026-10-17）。
 *
 * domain entity 全程明文；落库前经 [UiamCryptoService] 密文化（AES-256-GCM v1:）+ 算盲索引
 * （HMAC-SHA256），读出后解密。等值查询一律走 *_idx 盲索引列（E.164/trim+小写归一后 HMAC），
 * 密文列（PRIMARY_EMAIL/PRIMARY_PHONE）上不出现任何 WHERE 条件（随机 IV 不可等值比较）。
 */
@Repository
open class IdentityRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
    private val crypto: UiamCryptoService
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = IdentityIdentities.IDENTITY_IDENTITIES
    private val table = t
    private val allFields = t.fields()

    // ================================ Query Methods ================================

    open fun findIdentityById(id: Long): IdentityEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id))
            .limit(1)
            .fetchOne(::mapIdentity)
    }

    open fun findIdentityByUuid(uuid: String): IdentityEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapIdentity)
    }

    /** 批量按内部 id 查询（uuid 化响应组装用，一次 IN 查询避免 N+1）。 */
    open fun findIdentitiesByIds(ids: Collection<Long>): List<IdentityEntity> {
        if (ids.isEmpty()) return emptyList()
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.`in`(ids))
            .and(t.DELETED_AT.isNull)
            .fetch(::mapIdentity)
    }

    /** 邮箱等值反查：走盲索引列（归一后 HMAC），密文列禁止 WHERE。归一后空白 → 不命中。 */
    open fun findIdentityByTenantAndEmail(tenantId: Long, email: String): IdentityEntity? {
        val emailIdx = crypto.emailIndex(email) ?: return null
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.PRIMARY_EMAIL_IDX.eq(emailIdx))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapIdentity)
    }

    /** 手机号等值反查：走盲索引列（E.164 归一后 HMAC），密文列禁止 WHERE。归一后空白 → 不命中。 */
    open fun findIdentityByTenantAndPhone(tenantId: Long, phone: String): IdentityEntity? {
        val phoneIdx = crypto.phoneIndex(phone) ?: return null
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.PRIMARY_PHONE_IDX.eq(phoneIdx))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapIdentity)
    }

    open fun findIdentityByTenantAndExternalId(tenantId: Long, externalId: String): IdentityEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.EXTERNAL_ID.eq(externalId))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapIdentity)
    }

    // ================================ Mutation Methods ================================

    open fun insertIdentity(entity: IdentityEntity): Int {
        prepareIdentityForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.NAME, entity.name)
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.PRIMARY_EMAIL, crypto.encrypt(crypto.normalizeEmail(entity.primaryEmail)))
            .set(t.PRIMARY_EMAIL_IDX, crypto.emailIndex(entity.primaryEmail))
            .set(t.PRIMARY_PHONE, crypto.encrypt(crypto.normalizePhone(entity.primaryPhone)))
            .set(t.PRIMARY_PHONE_IDX, crypto.phoneIndex(entity.primaryPhone))
            .set(t.AVATAR_URL, entity.avatarUrl)
            .set(t.STATUS, entity.status?.toShort())
            .set(t.SOURCE, entity.source)
            .set(t.EXTERNAL_ID, entity.externalId)
            .set(t.METADATA, entity.metadata)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.DELETED_BY, entity.deletedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .execute()
    }

    open fun updateIdentity(entity: IdentityEntity): Int {
        return dsl.update(table)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.NAME, entity.name)
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.PRIMARY_EMAIL, crypto.encrypt(crypto.normalizeEmail(entity.primaryEmail)))
            .set(t.PRIMARY_EMAIL_IDX, crypto.emailIndex(entity.primaryEmail))
            .set(t.PRIMARY_PHONE, crypto.encrypt(crypto.normalizePhone(entity.primaryPhone)))
            .set(t.PRIMARY_PHONE_IDX, crypto.phoneIndex(entity.primaryPhone))
            .set(t.AVATAR_URL, entity.avatarUrl)
            .set(t.STATUS, entity.status?.toShort())
            .set(t.SOURCE, entity.source)
            .set(t.EXTERNAL_ID, entity.externalId)
            .set(t.METADATA, entity.metadata)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.DELETED_BY, entity.deletedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .where(t.ID.eq(entity.id))
            .execute()
    }

    // ================================ Private Helpers ================================

    private fun prepareIdentityForInsert(entity: IdentityEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        if (entity.createdAt == null) {
            entity.createdAt = now
        }
        if (entity.updatedAt == null) {
            entity.updatedAt = entity.createdAt ?: now
        }
    }

    private fun mapIdentity(record: Record): IdentityEntity {
        return IdentityEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            name = record.get(t.NAME),
            displayName = record.get(t.DISPLAY_NAME),
            primaryEmail = crypto.decrypt(record.get(t.PRIMARY_EMAIL)),
            primaryPhone = crypto.decrypt(record.get(t.PRIMARY_PHONE)),
            avatarUrl = record.get(t.AVATAR_URL),
            status = record.get(t.STATUS)?.toInt(),
            source = record.get(t.SOURCE),
            externalId = record.get(t.EXTERNAL_ID),
            metadata = record.get(t.METADATA),
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
            deletedBy = record.get(t.DELETED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
