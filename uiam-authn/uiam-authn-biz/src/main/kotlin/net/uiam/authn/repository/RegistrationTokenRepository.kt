package net.uiam.authn.repository

import org.jooq.DSLContext
import org.springframework.stereotype.Repository
import net.uiam.authn.domain.entity.RegistrationTokenEntity
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthnRegistrationTokens
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * RFC 7591 初始访问令牌仓储（S091）
 *
 * findByTokenHash / consume 面向匿名 DCR 请求：跨租户按 hash 精确命中，
 * 须 `runWithoutTenantFilter`（同 [ApplicationRepository.findAppByClientId]），
 * 租户归属由令牌行本身携带并作为消费结果返回。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
@Repository
open class RegistrationTokenRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = AuthnRegistrationTokens.AUTHN_REGISTRATION_TOKENS
    private val allFields = t.fields()

    open fun insert(entity: RegistrationTokenEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(t)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.NAME, entity.name)
            .set(t.TOKEN_HASH, entity.tokenHash)
            .set(t.ALLOWED_SCOPES, entity.allowedScopes)
            .set(t.STATUS, entity.status.toShort())
            .set(t.MAX_USES, entity.maxUses)
            .set(t.USE_COUNT, entity.useCount)
            .set(t.EXPIRES_AT, toLocalDateTime(entity.expiresAt))
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .execute()
    }

    /** 按哈希查有效令牌（status=1 且未软删）；跨租户，调用方不携带租户上下文 */
    open fun findByTokenHash(tokenHash: String): RegistrationTokenEntity? = runWithoutTenantFilter {
        dsl.select(*allFields)
            .from(t)
            .where(t.TOKEN_HASH.eq(tokenHash))
            .and(t.STATUS.eq(1.toShort()))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 守卫式原子消费：use_count+1 仅在「有效/未过期/未超限」前提下成功，
     * 并发竞态由单条 UPDATE 的谓词兜底；返回 false = 已被并发耗尽。
     */
    open fun consume(uuid: String, now: OffsetDateTime): Boolean = runWithoutTenantFilter {
        dsl.update(t)
            .set(t.USE_COUNT, t.USE_COUNT + 1)
            .set(t.UPDATED_AT, toLocalDateTime(now))
            .where(t.UUID.eq(uuid))
            .and(t.STATUS.eq(1.toShort()))
            .and(t.DELETED_AT.isNull)
            .and(t.EXPIRES_AT.gt(toLocalDateTime(now)))
            .and(t.MAX_USES.eq(-1).or(t.USE_COUNT.lessThan(t.MAX_USES)))
            .execute() == 1
    }

    open fun listByTenant(tenantId: Long): List<RegistrationTokenEntity> {
        return dsl.select(*allFields)
            .from(t)
            .where(t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .orderBy(t.CREATED_AT.desc())
            .fetch(::map)
    }

    /** 吊销（status 1→0）；租户谓词强制，跨租户吊销返回 false */
    open fun revoke(tenantId: Long, uuid: String, now: OffsetDateTime): Int {
        return dsl.update(t)
            .set(t.STATUS, 0.toShort())
            .set(t.UPDATED_AT, toLocalDateTime(now))
            .where(t.UUID.eq(uuid))
            .and(t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t))
            .and(t.STATUS.eq(1.toShort()))
            .and(t.DELETED_AT.isNull)
            .execute()
    }

    private fun prepareForInsert(entity: RegistrationTokenEntity) {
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

    private fun map(record: org.jooq.Record): RegistrationTokenEntity {
        return RegistrationTokenEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            name = record.get(t.NAME),
            tokenHash = record.get(t.TOKEN_HASH),
            allowedScopes = record.get(t.ALLOWED_SCOPES),
            status = record.get(t.STATUS)?.toInt() ?: 1,
            maxUses = record.get(t.MAX_USES) ?: 10,
            useCount = record.get(t.USE_COUNT) ?: 0,
            expiresAt = record.get(t.EXPIRES_AT)?.let(::toOffsetDateTime),
            createdBy = record.get(t.CREATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? = dateTime?.toLocalDateTime()

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime = value.atOffset(ZoneOffset.UTC)
}
