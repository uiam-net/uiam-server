package net.uiam.core.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.core.domain.entity.IdentitySourceSyncTaskEntity
import net.uiam.db.tables.IdentitySourceSyncTasks
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 身份源同步任务仓储（identity_source_sync_tasks，桥接域）。
 *
 * 同步执行留痕与统计：pending → running → succeeded/failed 终态盖写，
 * 统计/错误摘要定点回写，超时 pending 由守护任务回收。
 * 每条语句追加租户谓词（显式 tenantId 参数 + [andTenantIdIfScoped] 双保险）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Repository
open class IdentitySourceSyncTaskRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    private val t = IdentitySourceSyncTasks.IDENTITY_SOURCE_SYNC_TASKS
    private val table = t
    private val allFields = t.fields()

    open fun insert(entity: IdentitySourceSyncTaskEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SOURCE_ID, entity.sourceId)
            .set(t.TRIGGER_TYPE, entity.triggerType)
            .set(t.STATUS, entity.status)
            .set(t.STATS_JSON, entity.statsJson)
            .set(t.ERROR_SUMMARY, entity.errorSummary)
            .set(t.STARTED_AT, toLocalDateTime(entity.startedAt))
            .set(t.FINISHED_AT, toLocalDateTime(entity.finishedAt))
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun findByUuid(uuid: String): IdentitySourceSyncTaskEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::map)
    }

    open fun findById(id: Long): IdentitySourceSyncTaskEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 按身份源分页（统一查询标准入口）：排序经 [SortField] 白名单映射传入。
     */
    open fun pageBySource(
        sourceId: Long,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<IdentitySourceSyncTaskEntity> {
        return dsl.pageSelect(
            table,
            t.SOURCE_ID.eq(sourceId).andTenantIdIfScoped(t),
            orderBy,
            pageNum,
            pageSize,
            ::map,
            *allFields
        )
    }

    /**
     * 状态推进：running 时写 startedAt，终态时写 finishedAt。
     *
     * [startedAt] / [finishedAt] 为 null = 不盖写该列（如 succeeded 终态必须保留
     * running 阶段已写入的开始时间）。STATUS / UPDATED_AT 每次必写。
     */
    open fun updateStatus(id: Long, status: String, startedAt: OffsetDateTime?, finishedAt: OffsetDateTime?): Int {
        // 以 STATUS + UPDATED_AT 播种拿到 UpdateSetMoreStep，时间列按需追加（与
        // IdentitySourceRepository.updateBridgeFlags 同款条件盖写）
        var step = dsl.update(table)
            .set(t.STATUS, status)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
        startedAt?.let { step = step.set(t.STARTED_AT, toLocalDateTime(it)) }
        finishedAt?.let { step = step.set(t.FINISHED_AT, toLocalDateTime(it)) }
        return step
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 同步统计回写（JSON，按实体族的 created/updated/skipped 计数）。
     */
    open fun updateStats(id: Long, statsJson: String): Int {
        return dsl.update(table)
            .set(t.STATS_JSON, statsJson)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 失败摘要回写（终态；null = 清除）。
     */
    open fun updateError(id: Long, errorSummary: String?): Int {
        return dsl.update(table)
            .set(t.ERROR_SUMMARY, errorSummary)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 早于 [createdBefore] 仍处 pending 的任务（守护回收：Sidecar 拉走后失联的任务置 failed）。
     */
    open fun findPending(sourceId: Long, createdBefore: OffsetDateTime): List<IdentitySourceSyncTaskEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.SOURCE_ID.eq(sourceId)
                    .and(t.STATUS.eq(STATUS_PENDING))
                    .and(t.CREATED_AT.lt(toLocalDateTime(createdBefore)))
                    .andTenantIdIfScoped(t)
            )
            .orderBy(t.CREATED_AT)
            .fetch(::map)
    }

    // ========== private ==========

    private fun prepareForInsert(entity: IdentitySourceSyncTaskEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.status.isNullOrBlank()) entity.status = STATUS_PENDING
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
    }

    private fun map(record: Record): IdentitySourceSyncTaskEntity {
        return IdentitySourceSyncTaskEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            sourceId = record.get(t.SOURCE_ID),
            triggerType = record.get(t.TRIGGER_TYPE),
            status = record.get(t.STATUS) ?: STATUS_PENDING,
            statsJson = record.get(t.STATS_JSON),
            errorSummary = record.get(t.ERROR_SUMMARY),
            startedAt = record.get(t.STARTED_AT)?.let(::toOffsetDateTime),
            finishedAt = record.get(t.FINISHED_AT)?.let(::toOffsetDateTime),
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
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
        /** 任务初始状态值。 */
        const val STATUS_PENDING = "pending"
    }
}
