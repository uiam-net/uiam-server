package net.uiam.core.repository

import net.uiam.core.domain.entity.AccountTransferEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.db.tables.IdentityAccountTransfers
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class AccountTransferRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = IdentityAccountTransfers.IDENTITY_ACCOUNT_TRANSFERS
    private val table = t
    private val allFields = t.fields()

    // ================================ Query Methods ================================

    open fun listAccountTransfersByMembershipId(membershipId: Long): List<AccountTransferEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.MEMBERSHIP_ID.eq(membershipId))
            .orderBy(t.CREATED_AT.desc())
            .fetch(::mapAccountTransfer)
    }

    // ================================ Mutation Methods ================================

    open fun insertAccountTransfer(entity: AccountTransferEntity): Int {
        prepareAccountTransferForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.MEMBERSHIP_ID, entity.membershipId)
            .set(t.FROM_IDENTITY_ID, entity.fromIdentityId)
            .set(t.TO_IDENTITY_ID, entity.toIdentityId)
            .set(t.TRANSFER_REASON, entity.transferReason)
            .set(t.OPERATED_BY, entity.operatedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .execute()
    }

    // ================================ Private Helpers ================================

    private fun prepareAccountTransferForInsert(entity: AccountTransferEntity) {
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        if (entity.createdAt == null) {
            entity.createdAt = OffsetDateTime.now()
        }
    }

    private fun mapAccountTransfer(record: Record): AccountTransferEntity {
        return AccountTransferEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            membershipId = record.get(t.MEMBERSHIP_ID),
            fromIdentityId = record.get(t.FROM_IDENTITY_ID),
            toIdentityId = record.get(t.TO_IDENTITY_ID),
            transferReason = record.get(t.TRANSFER_REASON),
            operatedBy = record.get(t.OPERATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
