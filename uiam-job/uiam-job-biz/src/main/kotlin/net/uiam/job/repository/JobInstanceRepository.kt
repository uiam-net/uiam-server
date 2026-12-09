package net.uiam.job.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.jooq.UpdateSetMoreStep
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.db.tables.JobInstances
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime

/**
 * 任务实例 Repository（job-center）。
 *
 * tenant_id 是租户感知列（平台级为空）——本表不进 TenantScopedTables，
 * 作用域由查询条件显式下推（域中介模式）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Repository
open class JobInstanceRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = JobInstances.JOB_INSTANCES

    data class JobInstanceRow(
        val id: Long,
        val uuid: String,
        val kind: String,
        val handlerName: String?,
        val definitionUuid: String?,
        val status: String,
        val domainStatus: String?,
        val progress: Int?,
        val message: String?,
        val idemKey: String?,
        val bizRef: String?,
        val triggerSource: String?,
        val beginAt: LocalDateTime?,
        val endAt: LocalDateTime?,
        val tenantId: Long?,
        val createdBy: String?,
        val createdAt: LocalDateTime?,
        val updatedAt: LocalDateTime?,
    )

    private val allFields = arrayOf(
        t.ID, t.UUID, t.KIND, t.HANDLER_NAME, t.DEFINITION_UUID, t.STATUS,
        t.DOMAIN_STATUS, t.PROGRESS, t.MESSAGE, t.IDEM_KEY, t.BIZ_REF,
        t.TRIGGER_SOURCE, t.BEGIN_AT, t.END_AT, t.TENANT_ID, t.CREATED_BY,
        t.CREATED_AT, t.UPDATED_AT,
    )

    private fun mapRow(record: Record): JobInstanceRow = JobInstanceRow(
        id = record.get(t.ID) ?: 0L,
        uuid = record.get(t.UUID) ?: "",
        kind = record.get(t.KIND) ?: "",
        handlerName = record.get(t.HANDLER_NAME),
        definitionUuid = record.get(t.DEFINITION_UUID),
        status = record.get(t.STATUS) ?: "pending",
        domainStatus = record.get(t.DOMAIN_STATUS),
        progress = record.get(t.PROGRESS),
        message = record.get(t.MESSAGE),
        idemKey = record.get(t.IDEM_KEY),
        bizRef = record.get(t.BIZ_REF),
        triggerSource = record.get(t.TRIGGER_SOURCE),
        beginAt = record.get(t.BEGIN_AT),
        endAt = record.get(t.END_AT),
        tenantId = record.get(t.TENANT_ID),
        createdBy = record.get(t.CREATED_BY),
        createdAt = record.get(t.CREATED_AT),
        updatedAt = record.get(t.UPDATED_AT),
    )

    open fun insert(
        kind: String,
        handlerName: String?,
        definitionUuid: String?,
        domainStatus: String?,
        idemKey: String?,
        bizRef: String?,
        triggerSource: String?,
        tenantId: Long?,
        createdBy: String?,
    ): JobInstanceRow {
        val id = snowflakeIdGenerator.nextId()
        val uuid = UuidUtils.generateV7()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.KIND, kind)
            .set(t.HANDLER_NAME, handlerName)
            .set(t.DEFINITION_UUID, definitionUuid)
            .set(t.STATUS, "pending")
            .set(t.DOMAIN_STATUS, domainStatus)
            .set(t.IDEM_KEY, idemKey)
            .set(t.BIZ_REF, bizRef)
            .set(t.TRIGGER_SOURCE, triggerSource)
            .set(t.TENANT_ID, tenantId)
            .set(t.CREATED_BY, createdBy)
            .set(t.UPDATED_AT, LocalDateTime.now())
            .execute()
        return findById(id)!!
    }

    open fun findById(id: Long): JobInstanceRow? =
        dsl.select(*allFields).from(t).where(t.ID.eq(id)).fetchOne(::mapRow)

    open fun findByUuid(uuid: String): JobInstanceRow? =
        dsl.select(*allFields).from(t).where(t.UUID.eq(uuid)).fetchOne(::mapRow)

    open fun page(
        extraCondition: Condition?,
        orderBy: List<SortField<*>>,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<JobInstanceRow> {
        val condition = extraCondition ?: DSL.noCondition()
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::mapRow, *allFields)
    }

    /**
     * 执行进度回写（PATCH 语义；终态语义/告警在服务层）。
     * beginAt/endAt 由服务层按状态语义决定是否盖写（null = 不改）。
     */
    open fun patchExecution(
        id: Long,
        status: String?,
        domainStatus: String?,
        progress: Int?,
        message: String?,
        beginAt: LocalDateTime?,
        endAt: LocalDateTime?,
    ): Int {
        var step: UpdateSetMoreStep<*> = dsl.update(t).set(t.UPDATED_AT, LocalDateTime.now())
        status?.let { step = step.set(t.STATUS, it) }
        domainStatus?.let { step = step.set(t.DOMAIN_STATUS, it) }
        progress?.let { step = step.set(t.PROGRESS, it) }
        message?.let { step = step.set(t.MESSAGE, it) }
        beginAt?.let { step = step.set(t.BEGIN_AT, it) }
        endAt?.let { step = step.set(t.END_AT, it) }
        return step.where(t.ID.eq(id)).execute()
    }

    /** FIFO 探测候选（认领仍需 CAS，多进程互斥由 claimCas 保证） */
    open fun findPendingByKinds(kinds: Collection<String>, limit: Int): List<JobInstanceRow> =
        dsl.select(*allFields).from(t)
            .where(t.STATUS.eq("pending").and(t.KIND.`in`(kinds)))
            .orderBy(t.CREATED_AT.asc(), t.ID.asc())
            .limit(limit)
            .fetch(::mapRow)

    /** CAS 认领：仅当仍处 pending 时置 running 并盖 begin_at（多进程互斥） */
    open fun claimCas(id: Long, now: LocalDateTime): Int =
        dsl.update(t)
            .set(t.STATUS, "running")
            .set(t.BEGIN_AT, now)
            .set(t.UPDATED_AT, now)
            .where(t.ID.eq(id).and(t.STATUS.eq("pending")))
            .execute()
}
