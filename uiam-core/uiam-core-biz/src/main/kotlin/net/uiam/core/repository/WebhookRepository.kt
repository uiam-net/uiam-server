package net.uiam.core.repository

import net.uiam.core.domain.entity.WebhookDeliveryEntity
import net.uiam.core.domain.entity.WebhookEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.db.tables.NotifyWebhookDeliveries
import net.uiam.db.tables.NotifyWebhooks
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * Webhook Repository（订阅 + 投递记录）
 *
 * @author UIAM Team
 */
@Repository
open class WebhookRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val w = NotifyWebhooks.NOTIFY_WEBHOOKS
    private val d = NotifyWebhookDeliveries.NOTIFY_WEBHOOK_DELIVERIES

    private val allWFields = arrayOf(
        w.ID, w.UUID, w.TENANT_ID, w.SPACE_ID, w.NAME, w.URL, w.EVENTS, w.SECRET, w.HEADERS,
        w.CONTENT_TYPE, w.TIMEOUT_MS, w.MAX_RETRIES, w.LAST_TRIGGERED_AT, w.LAST_SUCCESS_AT,
        w.STATUS, w.CREATED_BY, w.CREATED_AT, w.UPDATED_BY, w.UPDATED_AT, w.DELETED_AT
    )

    // ================================ Webhook Query ================================

    open fun findById(id: Long): WebhookEntity? =
        dsl.select(*allWFields).from(w).where(w.ID.eq(id).andTenantIdIfScoped(w)).and(w.DELETED_AT.isNull).fetchOne(::mapWebhook)

    open fun findByUuid(uuid: String): WebhookEntity? =
        dsl.select(*allWFields).from(w).where(w.UUID.eq(uuid).andTenantIdIfScoped(w)).and(w.DELETED_AT.isNull).fetchOne(::mapWebhook)

    /**
     * Webhook 订阅列表（统一查询标准入口）。
     *
     * 基线谓词（tenant + space + 软删）在仓储层强制追加，[extraCondition] 是
     * WebhookRsqlFilterAdapter 编译产物（filter/q），二者 AND——作用域边界不可被查询语言覆盖。
     * 排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageWebhooksByFilter(
        tenantId: Long, spaceId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long, pageSize: Long
    ): PageResult<WebhookEntity> {
        var condition: Condition = w.DELETED_AT.isNull
            .and(w.TENANT_ID.eq(tenantId)).and(w.SPACE_ID.eq(spaceId))
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(w, condition, orderBy, pageNum, pageSize, ::mapWebhook, *allWFields)
    }

    /**
     * 查找订阅了某事件的活跃 webhook。
     *
     * spaceId=0 为租户级订阅：只匹配 space_id=0；非零 spaceId 同时匹配本级与租户级
     * （space_id IN (0, spaceId)）——租户级订阅可收到任意具体 space 发布的事件。
     */
    open fun findActiveByEvent(tenantId: Long, spaceId: Long, event: String): List<WebhookEntity> {
        return dsl.select(*allWFields).from(w)
            .where(w.DELETED_AT.isNull)
            .and(w.TENANT_ID.eq(tenantId))
            .and(if (spaceId == 0L) w.SPACE_ID.eq(0L) else w.SPACE_ID.`in`(0L, spaceId))
            .and(w.STATUS.eq(1))
            // 事件列表为 JSON 数组字符串，用 LIKE 粗匹配
            .and(w.EVENTS.like("%\"$event\"%"))
            .fetch(::mapWebhook)
    }

    /**
     * 按 name 精确查找未删除的 webhook（幂等 upsert 的判存入口）。
     *
     * (tenant_id, space_id, name) 无唯一约束、create 路径亦不查重，同名单是可达数据态；
     * 判存只需任意一行，故 limit 1 把截断下推到 DB（同 AppGroupRepository.findByUuid），
     * 多行时 fetchOne 也不会抛裸 jOOQ 异常。
     */
    open fun findByTenantAndName(tenantId: Long, spaceId: Long, name: String): WebhookEntity? =
        dsl.select(*allWFields).from(w)
            .where(w.DELETED_AT.isNull)
            .and(w.TENANT_ID.eq(tenantId)).and(w.SPACE_ID.eq(spaceId)).and(w.NAME.eq(name))
            .limit(1)
            .fetchOne(::mapWebhook)

    // ================================ Webhook Mutation ================================

    open fun insert(entity: WebhookEntity): Int {
        prepareWebhookForInsert(entity)
        return dsl.insertInto(w)
            .set(w.ID, entity.id).set(w.UUID, entity.uuid)
            .set(w.TENANT_ID, entity.tenantId).set(w.SPACE_ID, entity.spaceId)
            .set(w.NAME, entity.name).set(w.URL, entity.url).set(w.EVENTS, entity.events)
            .set(w.SECRET, entity.secret).set(w.HEADERS, entity.headers)
            .set(w.CONTENT_TYPE, entity.contentType).set(w.TIMEOUT_MS, entity.timeoutMs)
            .set(w.MAX_RETRIES, entity.maxRetries).set(w.STATUS, entity.status)
            .set(w.CREATED_BY, entity.createdBy).set(w.UPDATED_BY, entity.updatedBy)
            .set(w.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(w.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: WebhookEntity): Int {
        return dsl.update(w)
            .set(w.NAME, entity.name).set(w.URL, entity.url).set(w.EVENTS, entity.events)
            .set(w.SECRET, entity.secret).set(w.HEADERS, entity.headers)
            .set(w.CONTENT_TYPE, entity.contentType).set(w.TIMEOUT_MS, entity.timeoutMs)
            .set(w.MAX_RETRIES, entity.maxRetries).set(w.STATUS, entity.status)
            .set(w.UPDATED_BY, entity.updatedBy).set(w.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(w.ID.eq(entity.id).andTenantIdIfScoped(w)).and(w.DELETED_AT.isNull)
            .execute()
    }

    open fun softDelete(id: Long, operator: String?): Int =
        dsl.update(w).set(w.DELETED_AT, LocalDateTime.now()).set(w.UPDATED_BY, operator)
            .set(w.UPDATED_AT, LocalDateTime.now())
            .where(w.ID.eq(id).andTenantIdIfScoped(w)).and(w.DELETED_AT.isNull).execute()

    open fun markTriggered(id: Long, success: Boolean) {
        val now = LocalDateTime.now()
        val update = dsl.update(w).set(w.LAST_TRIGGERED_AT, now)
        if (success) update.set(w.LAST_SUCCESS_AT, now)
        update.where(w.ID.eq(id).andTenantIdIfScoped(w)).execute()
    }

    // ================================ Delivery ================================

    open fun insertDelivery(entity: WebhookDeliveryEntity): Int {
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = OffsetDateTime.now()
        return dsl.insertInto(d)
            .set(d.ID, entity.id).set(d.UUID, entity.uuid)
            .set(d.TENANT_ID, entity.tenantId).set(d.WEBHOOK_ID, entity.webhookId)
            .set(d.EVENT, entity.event).set(d.EVENT_ID, entity.eventId)
            .set(d.PAYLOAD, entity.payload).set(d.ATTEMPT, entity.attempt)
            .set(d.STATUS, entity.status).set(d.HTTP_STATUS, entity.httpStatus)
            .set(d.RESPONSE_BODY, entity.responseBody).set(d.ERROR_MESSAGE, entity.errorMessage)
            .set(d.DURATION_MS, entity.durationMs).set(d.NEXT_RETRY_AT, toLocalDateTime(entity.nextRetryAt))
            .set(d.CREATED_AT, toLocalDateTime(entity.createdAt))
            .execute()
    }

    /**
     * 投递记录列表（统一查询标准入口）。
     *
     * 基线谓词（webhook id 路径参数 + 租户）在仓储层强制追加——路径参数是基线不是 selector，
     * [extraCondition] 是 WebhookDeliveryRsqlFilterAdapter 编译产物（filter/q），二者 AND。
     * 排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageDeliveriesByFilter(
        webhookId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<WebhookDeliveryEntity> {
        val dFields = arrayOf(
            d.ID, d.UUID, d.TENANT_ID, d.WEBHOOK_ID, d.EVENT, d.EVENT_ID, d.PAYLOAD, d.ATTEMPT,
            d.STATUS, d.HTTP_STATUS, d.RESPONSE_BODY, d.ERROR_MESSAGE, d.DURATION_MS, d.NEXT_RETRY_AT, d.CREATED_AT
        )
        var condition: Condition = d.WEBHOOK_ID.eq(webhookId).andTenantIdIfScoped(d)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(d, condition, orderBy, pageNum, pageSize, ::mapDelivery, *dFields)
    }

    // ================================ Helpers ================================

    private fun prepareWebhookForInsert(entity: WebhookEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
    }

    private fun mapWebhook(record: Record): WebhookEntity = WebhookEntity(
        id = record.get(w.ID), uuid = record.get(w.UUID),
        tenantId = record.get(w.TENANT_ID), spaceId = record.get(w.SPACE_ID) ?: 0,
        name = record.get(w.NAME), url = record.get(w.URL), events = record.get(w.EVENTS),
        secret = record.get(w.SECRET), headers = record.get(w.HEADERS),
        contentType = record.get(w.CONTENT_TYPE) ?: "application/json",
        timeoutMs = record.get(w.TIMEOUT_MS) ?: 5000,
        maxRetries = record.get(w.MAX_RETRIES) ?: 3,
        lastTriggeredAt = record.get(w.LAST_TRIGGERED_AT)?.let(::toOffsetDateTime),
        lastSuccessAt = record.get(w.LAST_SUCCESS_AT)?.let(::toOffsetDateTime),
        status = record.get(w.STATUS) ?: 1,
        createdBy = record.get(w.CREATED_BY), createdAt = record.get(w.CREATED_AT)?.let(::toOffsetDateTime),
        updatedBy = record.get(w.UPDATED_BY), updatedAt = record.get(w.UPDATED_AT)?.let(::toOffsetDateTime),
        deletedAt = record.get(w.DELETED_AT)?.let(::toOffsetDateTime)
    )

    private fun mapDelivery(record: Record): WebhookDeliveryEntity = WebhookDeliveryEntity(
        id = record.get(d.ID), uuid = record.get(d.UUID),
        tenantId = record.get(d.TENANT_ID), webhookId = record.get(d.WEBHOOK_ID),
        event = record.get(d.EVENT), eventId = record.get(d.EVENT_ID),
        payload = record.get(d.PAYLOAD), attempt = record.get(d.ATTEMPT) ?: 1,
        status = record.get(d.STATUS) ?: "pending",
        httpStatus = record.get(d.HTTP_STATUS), responseBody = record.get(d.RESPONSE_BODY),
        errorMessage = record.get(d.ERROR_MESSAGE), durationMs = record.get(d.DURATION_MS),
        nextRetryAt = record.get(d.NEXT_RETRY_AT)?.let(::toOffsetDateTime),
        createdAt = record.get(d.CREATED_AT)?.let(::toOffsetDateTime)
    )

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime = value.atOffset(ZoneOffset.UTC)
    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? = value?.toLocalDateTime()
}
