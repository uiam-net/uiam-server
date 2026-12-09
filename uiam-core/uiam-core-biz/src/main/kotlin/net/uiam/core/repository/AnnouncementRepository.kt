package net.uiam.core.repository

import net.uiam.core.domain.entity.AnnouncementEntity
import net.uiam.core.domain.entity.AnnouncementReadEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.db.tables.NotifyAnnouncementReads
import net.uiam.db.tables.NotifyAnnouncements
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 通知公告 Repository
 *
 * @author UIAM Team
 */
@Repository
open class AnnouncementRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val a = NotifyAnnouncements.NOTIFY_ANNOUNCEMENTS
    private val r = NotifyAnnouncementReads.NOTIFY_ANNOUNCEMENT_READS

    private val allAnnFields = arrayOf(
        a.ID, a.UUID, a.TENANT_ID, a.SPACE_ID, a.TITLE, a.CONTENT, a.SUMMARY,
        a.CATEGORY, a.LEVEL, a.TARGET_TYPE, a.TARGET_IDS,
        a.SENDER_ID, a.SENDER_NAME, a.PUBLISH_AT, a.EXPIRE_AT,
        a.PINNED, a.READ_COUNT, a.STATUS,
        a.CREATED_BY, a.CREATED_AT, a.UPDATED_BY, a.UPDATED_AT, a.DELETED_AT
    )

    // ================================ Announcement Query ================================

    open fun findById(id: Long): AnnouncementEntity? =
        dsl.select(*allAnnFields).from(a)
            .where(a.ID.eq(id).andTenantIdIfScoped(a)).and(a.DELETED_AT.isNull)
            .fetchOne(::mapAnn)

    open fun findByUuid(uuid: String): AnnouncementEntity? =
        dsl.select(*allAnnFields).from(a)
            .where(a.UUID.eq(uuid).andTenantIdIfScoped(a)).and(a.DELETED_AT.isNull)
            .fetchOne(::mapAnn)

    /**
     * 管理端公告列表（统一查询标准入口）。
     *
     * 基线谓词（tenant + space + 软删）在仓储层强制追加，[extraCondition] 是
     * AnnouncementRsqlFilterAdapter 编译产物（filter/q），二者 AND——作用域边界不可被
     * 查询语言覆盖。排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageAnnouncementsByFilter(
        tenantId: Long,
        spaceId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AnnouncementEntity> {
        var condition: Condition = a.DELETED_AT.isNull
            .and(a.TENANT_ID.eq(tenantId))
            .and(a.SPACE_ID.eq(spaceId))
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(a, condition, orderBy, pageNum, pageSize, ::mapAnn, *allAnnFields)
    }

    /** 列出当前用户可见的已发布公告 */
    open fun listVisibleForUser(
        tenantId: Long,
        spaceId: Long,
        userId: Long,
        category: String?,
        includeExpired: Boolean,
        limit: Int
    ): List<AnnouncementEntity> {
        var condition: Condition = a.DELETED_AT.isNull
            .and(a.TENANT_ID.eq(tenantId))
            .and(a.SPACE_ID.eq(spaceId))
            .and(a.STATUS.eq(1))
        category?.let { condition = condition.and(a.CATEGORY.eq(it)) }
        if (!includeExpired) {
            condition = condition.and(a.EXPIRE_AT.isNull.or(a.EXPIRE_AT.gt(LocalDateTime.now())))
        }
        return dsl.select(*allAnnFields).from(a)
            .where(condition)
            .orderBy(a.PINNED.desc(), a.PUBLISH_AT.desc())
            .limit(limit)
            .fetch(::mapAnn)
    }

    // ================================ Announcement Mutation ================================

    open fun insert(entity: AnnouncementEntity): Int {
        prepareAnnForInsert(entity)
        return dsl.insertInto(a)
            .set(a.ID, entity.id)
            .set(a.UUID, entity.uuid)
            .set(a.TENANT_ID, entity.tenantId)
            .set(a.SPACE_ID, entity.spaceId)
            .set(a.TITLE, entity.title)
            .set(a.CONTENT, entity.content)
            .set(a.SUMMARY, entity.summary)
            .set(a.CATEGORY, entity.category)
            .set(a.LEVEL, entity.level)
            .set(a.TARGET_TYPE, entity.targetType)
            .set(a.TARGET_IDS, entity.targetIds)
            .set(a.SENDER_ID, entity.senderId)
            .set(a.SENDER_NAME, entity.senderName)
            .set(a.PUBLISH_AT, toLocalDateTime(entity.publishAt))
            .set(a.EXPIRE_AT, toLocalDateTime(entity.expireAt))
            .set(a.PINNED, entity.pinned)
            .set(a.READ_COUNT, entity.readCount)
            .set(a.STATUS, entity.status)
            .set(a.CREATED_BY, entity.createdBy)
            .set(a.UPDATED_BY, entity.updatedBy)
            .set(a.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(a.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: AnnouncementEntity): Int {
        return dsl.update(a)
            .set(a.TITLE, entity.title)
            .set(a.CONTENT, entity.content)
            .set(a.SUMMARY, entity.summary)
            .set(a.CATEGORY, entity.category)
            .set(a.LEVEL, entity.level)
            .set(a.TARGET_TYPE, entity.targetType)
            .set(a.TARGET_IDS, entity.targetIds)
            .set(a.SENDER_ID, entity.senderId)
            .set(a.SENDER_NAME, entity.senderName)
            .set(a.PUBLISH_AT, toLocalDateTime(entity.publishAt))
            .set(a.EXPIRE_AT, toLocalDateTime(entity.expireAt))
            .set(a.PINNED, entity.pinned)
            .set(a.STATUS, entity.status)
            .set(a.UPDATED_BY, entity.updatedBy)
            .set(a.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(a.ID.eq(entity.id).andTenantIdIfScoped(a))
            .and(a.DELETED_AT.isNull)
            .execute()
    }

    open fun softDelete(id: Long, operator: String?): Int =
        dsl.update(a)
            .set(a.DELETED_AT, LocalDateTime.now())
            .set(a.UPDATED_BY, operator)
            .set(a.UPDATED_AT, LocalDateTime.now())
            .where(a.ID.eq(id).andTenantIdIfScoped(a)).and(a.DELETED_AT.isNull)
            .execute()

    open fun incrementReadCount(id: Long) {
        dsl.update(a).set(a.READ_COUNT, a.READ_COUNT.plus(1)).where(a.ID.eq(id).andTenantIdIfScoped(a)).execute()
    }

    // ================================ Read Record ================================

    open fun findRead(announcementId: Long, userId: Long): AnnouncementReadEntity? =
        dsl.select(r.ID, r.UUID, r.TENANT_ID, r.SPACE_ID, r.ANNOUNCEMENT_ID, r.USER_ID, r.READ_AT, r.ACKED)
            .from(r)
            .where(r.ANNOUNCEMENT_ID.eq(announcementId).andTenantIdIfScoped(r)).and(r.USER_ID.eq(userId))
            .fetchOne(::mapRead)

    /** 标记已读（幂等，已存在则返回 false） */
    open fun markRead(announcementId: Long, tenantId: Long, spaceId: Long, userId: Long): Boolean {
        if (findRead(announcementId, userId) != null) return false
        val now = OffsetDateTime.now()
        val entity = AnnouncementReadEntity(
            id = snowflakeIdGenerator.nextId(),
            uuid = UuidUtils.generateV7(),
            tenantId = tenantId,
            spaceId = spaceId,
            announcementId = announcementId,
            userId = userId,
            readAt = now,
            acked = 0
        )
        dsl.insertInto(r)
            .set(r.ID, entity.id)
            .set(r.UUID, entity.uuid)
            .set(r.TENANT_ID, entity.tenantId)
            .set(r.SPACE_ID, entity.spaceId)
            .set(r.ANNOUNCEMENT_ID, entity.announcementId)
            .set(r.USER_ID, entity.userId)
            .set(r.READ_AT, toLocalDateTime(entity.readAt))
            .set(r.ACKED, entity.acked)
            .execute()
        return true
    }

    open fun ackRead(announcementId: Long, userId: Long): Int =
        dsl.update(r).set(r.ACKED, 1).where(r.ANNOUNCEMENT_ID.eq(announcementId).andTenantIdIfScoped(r)).and(r.USER_ID.eq(userId)).execute()

    /** 统计用户未读已发布公告数 */
    open fun countUnread(tenantId: Long, spaceId: Long, userId: Long): Int {
        // 已发布公告总数 - 该用户已读数
        val total = dsl.fetchCount(
            dsl.selectOne().from(a)
                .where(a.DELETED_AT.isNull)
                .and(a.TENANT_ID.eq(tenantId))
                .and(a.SPACE_ID.eq(spaceId))
                .and(a.STATUS.eq(1))
        )
        val readCount = dsl.fetchCount(
            dsl.selectOne().from(r)
                .where(r.USER_ID.eq(userId))
                .and(r.TENANT_ID.eq(tenantId))
                .and(r.SPACE_ID.eq(spaceId))
        )
        return (total - readCount).coerceAtLeast(0)
    }

    // ================================ Helpers ================================

    private fun prepareAnnForInsert(entity: AnnouncementEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
    }

    private fun mapAnn(record: Record): AnnouncementEntity = AnnouncementEntity(
        id = record.get(a.ID),
        uuid = record.get(a.UUID),
        tenantId = record.get(a.TENANT_ID),
        spaceId = record.get(a.SPACE_ID) ?: 0,
        title = record.get(a.TITLE),
        content = record.get(a.CONTENT),
        summary = record.get(a.SUMMARY),
        category = record.get(a.CATEGORY) ?: "system",
        level = record.get(a.LEVEL) ?: "info",
        targetType = record.get(a.TARGET_TYPE) ?: "all",
        targetIds = record.get(a.TARGET_IDS),
        senderId = record.get(a.SENDER_ID),
        senderName = record.get(a.SENDER_NAME),
        publishAt = record.get(a.PUBLISH_AT)?.let(::toOffsetDateTime),
        expireAt = record.get(a.EXPIRE_AT)?.let(::toOffsetDateTime),
        pinned = record.get(a.PINNED) ?: 0,
        readCount = record.get(a.READ_COUNT) ?: 0,
        status = record.get(a.STATUS) ?: 0,
        createdBy = record.get(a.CREATED_BY),
        createdAt = record.get(a.CREATED_AT)?.let(::toOffsetDateTime),
        updatedBy = record.get(a.UPDATED_BY),
        updatedAt = record.get(a.UPDATED_AT)?.let(::toOffsetDateTime),
        deletedAt = record.get(a.DELETED_AT)?.let(::toOffsetDateTime)
    )

    private fun mapRead(record: Record): AnnouncementReadEntity = AnnouncementReadEntity(
        id = record.get(r.ID),
        uuid = record.get(r.UUID),
        tenantId = record.get(r.TENANT_ID),
        spaceId = record.get(r.SPACE_ID) ?: 0,
        announcementId = record.get(r.ANNOUNCEMENT_ID),
        userId = record.get(r.USER_ID),
        readAt = record.get(r.READ_AT)?.let(::toOffsetDateTime),
        acked = record.get(r.ACKED) ?: 0
    )

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime =
        value.atOffset(ZoneOffset.UTC)

    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? = value?.toLocalDateTime()
}
