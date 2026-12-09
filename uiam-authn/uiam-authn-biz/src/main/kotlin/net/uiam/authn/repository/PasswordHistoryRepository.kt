package net.uiam.authn.repository

import net.uiam.authn.domain.entity.PasswordHistoryEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.db.tables.SecurityPasswordHistories
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 密码历史 Repository
 *
 * @author UIAM Team
 */
@Repository
open class PasswordHistoryRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = SecurityPasswordHistories.SECURITY_PASSWORD_HISTORIES

    private val allFields = arrayOf(
        t.ID, t.UUID, t.TENANT_ID, t.IDENTITY_ID, t.CREDENTIAL_ID,
        t.PASSWORD_HASH, t.ALGORITHM, t.CHANGED_BY, t.CHANGED_IP, t.CHANGE_REASON, t.CREATED_AT
    )

    /** 列出最近 N 条密码历史（用于重复校验，按时间倒序） */
    open fun listRecent(identityId: Long, limit: Int): List<PasswordHistoryEntity> =
        dsl.select(*allFields).from(t)
            .where(t.IDENTITY_ID.eq(identityId))
            .orderBy(t.CREATED_AT.desc())
            .limit(limit)
            .fetch(::map)

    open fun listAll(identityId: Long): List<PasswordHistoryEntity> =
        dsl.select(*allFields).from(t)
            .where(t.IDENTITY_ID.eq(identityId))
            .orderBy(t.CREATED_AT.desc())
            .fetch(::map)

    open fun insert(entity: PasswordHistoryEntity): Int {
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = OffsetDateTime.now()
        return dsl.insertInto(t)
            .set(t.ID, entity.id).set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId).set(t.IDENTITY_ID, entity.identityId)
            .set(t.CREDENTIAL_ID, entity.credentialId).set(t.PASSWORD_HASH, entity.passwordHash)
            .set(t.ALGORITHM, entity.algorithm).set(t.CHANGED_BY, entity.changedBy)
            .set(t.CHANGED_IP, entity.changedIp).set(t.CHANGE_REASON, entity.changeReason)
            .set(t.CREATED_AT, entity.createdAt?.let { it.toLocalDateTime() })
            .execute()
    }

    /** 仅保留最近 keepCount 条，其余删除（在每次新增后调用，控制体积） */
    open fun trim(identityId: Long, keepCount: Int): Int {
        // 删除较早的历史，仅保留最新的 keepCount 条
        val ids = dsl.select(t.ID).from(t)
            .where(t.IDENTITY_ID.eq(identityId))
            .orderBy(t.CREATED_AT.desc())
            .limit(keepCount)
            .fetch(t.ID)
        if (ids.isEmpty()) return 0
        return dsl.deleteFrom(t)
            .where(t.IDENTITY_ID.eq(identityId)).and(t.ID.notIn(ids))
            .execute()
    }

    private fun map(record: Record): PasswordHistoryEntity = PasswordHistoryEntity(
        id = record.get(t.ID), uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID), identityId = record.get(t.IDENTITY_ID),
        credentialId = record.get(t.CREDENTIAL_ID), passwordHash = record.get(t.PASSWORD_HASH),
        algorithm = record.get(t.ALGORITHM) ?: "bcrypt", changedBy = record.get(t.CHANGED_BY),
        changedIp = record.get(t.CHANGED_IP), changeReason = record.get(t.CHANGE_REASON) ?: "change",
        createdAt = record.get(t.CREATED_AT)?.let { it.atOffset(ZoneOffset.UTC) }
    )
}
