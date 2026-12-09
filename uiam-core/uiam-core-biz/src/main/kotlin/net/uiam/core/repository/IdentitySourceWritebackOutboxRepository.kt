package net.uiam.core.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.core.domain.entity.IdentitySourceWritebackOutboxEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation
import net.uiam.db.tables.IdentitySourceWritebackOutbox
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 身份源回写发件箱仓储（identity_source_writeback_outbox，桥接域）。
 *
 * UIAM → 老 ERP 出站事件的发件箱模式：业务事务内插 pending 行，中继任务先经 [claimDue]
 * 原子认领（sending + 租约，多节点防重）再投递 Sidecar，成功 sent，可重试失败退避重排
 * （回 pending），超限 dead（人工介入）。uuid 兼任下游 event_uuid（幂等消费键）。
 * 每条语句追加租户谓词。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Repository
open class IdentitySourceWritebackOutboxRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    private val t = IdentitySourceWritebackOutbox.IDENTITY_SOURCE_WRITEBACK_OUTBOX
    private val table = t
    private val allFields = t.fields()

    open fun insert(entity: IdentitySourceWritebackOutboxEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SOURCE_ID, entity.sourceId)
            .set(t.ENTITY_TYPE, entity.entityType?.code)
            .set(t.OPERATION, entity.operation?.code)
            .set(t.EXTERNAL_ID, entity.externalId)
            .set(t.INTERNAL_ID, entity.internalId)
            .set(t.PAYLOAD_JSON, entity.payloadJson)
            .set(t.STATUS, entity.status)
            .set(t.RETRY_COUNT, entity.retryCount)
            .set(t.NEXT_RETRY_AT, toLocalDateTime(entity.nextRetryAt))
            .set(t.LAST_ERROR, entity.lastError)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun findByUuid(uuid: String): IdentitySourceWritebackOutboxEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 到期待投递事件（pending 到期行 + 租约过期的 sending 行——认领后崩溃的自愈路径），
     * 按 id 稳定序分页。是否真的获得投递权由 [claimDue] 的条件更新裁定。
     */
    open fun findDue(now: OffsetDateTime, limit: Int): List<IdentitySourceWritebackOutboxEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.STATUS.`in`(STATUS_PENDING, STATUS_SENDING)
                    .and(t.NEXT_RETRY_AT.isNull.or(t.NEXT_RETRY_AT.le(toLocalDateTime(now))))
                    .andTenantIdIfScoped(t)
            )
            .orderBy(t.ID)
            .limit(limit)
            .fetch(::map)
    }

    /**
     * 认领到期行（多节点防重）：单条条件 UPDATE 原子置 sending + 写入租约下限。
     *
     * 仅当行仍处于 pending（或租约已过期的 sending——前次认领者崩溃自愈）且已到期时生效；
     * 租约应取长于单次投递超时（RPC 30 s → 租约 2 min）。
     *
     * @return 1 = 认领成功（本节点获得投递权）；0 = 已被其它节点认领或已不在可投递态
     */
    open fun claimDue(id: Long, leaseUntil: OffsetDateTime): Int {
        return dsl.update(table)
            .set(t.STATUS, STATUS_SENDING)
            .set(t.NEXT_RETRY_AT, toLocalDateTime(leaseUntil))
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(
                t.ID.eq(id)
                    .and(t.STATUS.`in`(STATUS_PENDING, STATUS_SENDING))
                    .and(t.NEXT_RETRY_AT.isNull.or(t.NEXT_RETRY_AT.le(toLocalDateTime(OffsetDateTime.now()))))
                    .andTenantIdIfScoped(t)
            )
            .execute()
    }

    /**
     * 投递成功：置 sent。
     */
    open fun markDelivered(id: Long): Int {
        return dsl.update(table)
            .set(t.STATUS, STATUS_SENT)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 投递暂缓（源离线/禁用等暂时不可投递）：仅把到期时间推后至 [nextRetryAt]，
     * 不消耗重试计数、不改写状态与 last_error——"不消耗重试的跳过"不能把行留置为
     * 永久到期（findDue 按 id 稳定序限量，留置行会占满窗口饿死其它源）。
     * 仅对仍处 pending 的行生效（认领发生在暂缓之前完成的投递流程里）。
     *
     * @return 1 = 已暂缓；0 = 行已被认领（sending）或已不在 pending
     */
    open fun deferDue(id: Long, nextRetryAt: OffsetDateTime): Int {
        return dsl.update(table)
            .set(t.NEXT_RETRY_AT, toLocalDateTime(nextRetryAt))
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).and(t.STATUS.eq(STATUS_PENDING)).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 投递失败重排：计数 +1 语义由调用方传入 [retryCount]，退避后重投。
     */
    open fun markRetry(id: Long, retryCount: Int, nextRetryAt: OffsetDateTime, lastError: String): Int {
        return dsl.update(table)
            .set(t.STATUS, STATUS_PENDING)
            .set(t.RETRY_COUNT, retryCount)
            .set(t.NEXT_RETRY_AT, toLocalDateTime(nextRetryAt))
            .set(t.LAST_ERROR, lastError)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 重试超限进入死信（人工介入，不再投递）。
     */
    open fun markDeadLetter(id: Long, lastError: String): Int {
        return dsl.update(table)
            .set(t.STATUS, STATUS_DEAD)
            .set(t.LAST_ERROR, lastError)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 回填外部标识（UIAM 新建对象经回写在源端拿到 external_id）。
     */
    open fun updateExternalId(id: Long, externalId: String): Int {
        return dsl.update(table)
            .set(t.EXTERNAL_ID, externalId)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    // ========== private ==========

    private fun prepareForInsert(entity: IdentitySourceWritebackOutboxEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.status.isNullOrBlank()) entity.status = STATUS_PENDING
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
    }

    private fun map(record: Record): IdentitySourceWritebackOutboxEntity {
        return IdentitySourceWritebackOutboxEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            sourceId = record.get(t.SOURCE_ID),
            entityType = BridgeEntityType.fromWire(record.get(t.ENTITY_TYPE)),
            operation = BridgeWritebackOperation.fromWire(record.get(t.OPERATION)),
            externalId = record.get(t.EXTERNAL_ID),
            internalId = record.get(t.INTERNAL_ID),
            payloadJson = record.get(t.PAYLOAD_JSON),
            status = record.get(t.STATUS) ?: STATUS_PENDING,
            retryCount = record.get(t.RETRY_COUNT) ?: 0,
            nextRetryAt = record.get(t.NEXT_RETRY_AT)?.let(::toOffsetDateTime),
            lastError = record.get(t.LAST_ERROR),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }

    companion object {
        /** 投递状态值（sending = 已被中继节点认领、投递中，带租约防多节点重复推送）。 */
        const val STATUS_PENDING = "pending"
        const val STATUS_SENDING = "sending"
        const val STATUS_SENT = "sent"
        const val STATUS_DEAD = "dead"
    }
}
