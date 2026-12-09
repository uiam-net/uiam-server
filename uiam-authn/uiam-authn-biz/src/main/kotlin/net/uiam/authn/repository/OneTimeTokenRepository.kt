package net.uiam.authn.repository

import net.uiam.authn.domain.entity.OneTimeTokenEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.db.tables.AuthnOneTimeTokens
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 一次性令牌 Repository
 *
 * @author UIAM Team
 */
@Repository
open class OneTimeTokenRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = AuthnOneTimeTokens.AUTHN_ONE_TIME_TOKENS

    private val allFields = arrayOf(
        t.ID, t.UUID, t.TENANT_ID, t.TOKEN, t.PURPOSE, t.CONTACT, t.IDENTITY_ID, t.CONTEXT,
        t.STATUS, t.EXPIRES_AT, t.CONSUMED_AT, t.CONSUMED_IP, t.CONSUMED_USER_AGENT, t.CREATED_AT
    )

    open fun findByToken(tokenHash: String): OneTimeTokenEntity? =
        dsl.select(*allFields).from(t).where(t.TOKEN.eq(tokenHash)).fetchOne(::map)

    open fun findByUuid(uuid: String): OneTimeTokenEntity? =
        dsl.select(*allFields).from(t).where(t.UUID.eq(uuid)).fetchOne(::map)

    /** 按联系方式查询活跃的某用途令牌（用于校验/限流） */
    open fun listPendingByContact(contact: String, purpose: String, limit: Int): List<OneTimeTokenEntity> =
        dsl.select(*allFields).from(t)
            .where(t.CONTACT.eq(contact)).and(t.PURPOSE.eq(purpose)).and(t.STATUS.eq("pending"))
            .orderBy(t.CREATED_AT.desc()).limit(limit)
            .fetch(::map)

    open fun countPendingInPeriod(contact: String, purpose: String, since: LocalDateTime): Int =
        dsl.fetchCount(
            dsl.selectOne().from(t)
                .where(t.CONTACT.eq(contact)).and(t.PURPOSE.eq(purpose))
                .and(t.STATUS.eq("pending")).and(t.CREATED_AT.ge(since))
        )

    open fun insert(entity: OneTimeTokenEntity): Int {
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = OffsetDateTime.now()
        return dsl.insertInto(t)
            .set(t.ID, entity.id).set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId).set(t.TOKEN, entity.token)
            .set(t.PURPOSE, entity.purpose).set(t.CONTACT, entity.contact)
            .set(t.IDENTITY_ID, entity.identityId).set(t.CONTEXT, entity.context)
            .set(t.STATUS, entity.status).set(t.EXPIRES_AT, toLocalDateTime(entity.expiresAt))
            .set(t.CONSUMED_AT, toLocalDateTime(entity.consumedAt))
            .set(t.CONSUMED_IP, entity.consumedIp).set(t.CONSUMED_USER_AGENT, entity.consumedUserAgent)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .execute()
    }

    /** 原子消费令牌：仅当状态为 pending 时更新为 accepted（避免并发重复使用） */
    open fun consumeAtomic(
        id: Long,
        consumedAt: OffsetDateTime,
        consumedIp: String?,
        consumedUserAgent: String?
    ): Int {
        return dsl.update(t)
            .set(t.STATUS, "accepted")
            .set(t.CONSUMED_AT, toLocalDateTime(consumedAt))
            .set(t.CONSUMED_IP, consumedIp)
            .set(t.CONSUMED_USER_AGENT, consumedUserAgent)
            .where(t.ID.eq(id)).and(t.STATUS.eq("pending"))
            .execute()
    }

    /** 批量标记过期（清理 pending 但已超时的令牌） */
    open fun markExpired(now: LocalDateTime): Int {
        return dsl.update(t)
            .set(t.STATUS, "expired")
            .where(t.STATUS.eq("pending")).and(t.EXPIRES_AT.lt(now))
            .execute()
    }

    open fun revoke(id: Long): Int {
        return dsl.update(t).set(t.STATUS, "revoked")
            .where(t.ID.eq(id)).and(t.STATUS.eq("pending"))
            .execute()
    }

    private fun map(record: Record): OneTimeTokenEntity = OneTimeTokenEntity(
        id = record.get(t.ID), uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID), token = record.get(t.TOKEN),
        purpose = record.get(t.PURPOSE) ?: "magic_link", contact = record.get(t.CONTACT),
        identityId = record.get(t.IDENTITY_ID), context = record.get(t.CONTEXT),
        status = record.get(t.STATUS) ?: "pending",
        expiresAt = record.get(t.EXPIRES_AT)?.let(::toOffsetDateTime),
        consumedAt = record.get(t.CONSUMED_AT)?.let(::toOffsetDateTime),
        consumedIp = record.get(t.CONSUMED_IP), consumedUserAgent = record.get(t.CONSUMED_USER_AGENT),
        createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime)
    )

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime = value.atOffset(ZoneOffset.UTC)
    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? = value?.toLocalDateTime()
}
