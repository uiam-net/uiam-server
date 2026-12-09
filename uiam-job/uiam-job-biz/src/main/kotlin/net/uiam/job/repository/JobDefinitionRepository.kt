package net.uiam.job.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.jooq.UpdateSetMoreStep
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.db.tables.JobDefinitions
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime

/**
 * 任务定义正本 Repository（job-center）。
 *
 * 平台级表（无 tenant_id，不注册 TenantScopedTables）；表名族 job_。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Repository
open class JobDefinitionRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = JobDefinitions.JOB_DEFINITIONS

    /** 定义行（仓储原始形态；词表列存小写 wire 值） */
    data class JobDefinitionRow(
        val id: Long,
        val uuid: String,
        val displayName: String?,
        val description: String?,
        val handlerName: String,
        val kind: String,
        val cron: String?,
        val intervalMs: Long?,
        val initialDelayMs: Long?,
        val param: String?,
        val retryCount: Int,
        val retryIntervalMs: Int,
        val triggerPolicy: String,
        val enabled: Boolean,
        val logPolicy: String,
        val bizRef: Boolean,
        val domainTag: String?,
        val nextFireAt: LocalDateTime?,
        val createdBy: String?,
        val updatedBy: String?,
        val createdAt: LocalDateTime?,
        val updatedAt: LocalDateTime?,
    )

    /** 插入草稿（id/uuid 由仓储生成；seeder 与 console 创建共用） */
    data class JobDefinitionDraft(
        val handlerName: String,
        val kind: String,
        val displayName: String? = null,
        val description: String? = null,
        val cron: String? = null,
        val intervalMs: Long? = null,
        val initialDelayMs: Long? = null,
        val param: String? = null,
        val retryCount: Int = 0,
        val retryIntervalMs: Int = 1000,
        val triggerPolicy: String = "scheduled",
        val enabled: Boolean = true,
        val logPolicy: String = "all",
        val bizRef: Boolean = false,
        val domainTag: String? = null,
        val createdBy: String? = null,
    )

    private val allFields = arrayOf(
        t.ID, t.UUID, t.DISPLAY_NAME, t.DESCRIPTION, t.HANDLER_NAME, t.KIND,
        t.CRON, t.INTERVAL_MS, t.INITIAL_DELAY_MS, t.PARAM, t.RETRY_COUNT,
        t.RETRY_INTERVAL_MS, t.TRIGGER_POLICY, t.ENABLED, t.LOG_POLICY,
        t.BIZ_REF, t.DOMAIN_TAG, t.NEXT_FIRE_AT, t.CREATED_BY, t.UPDATED_BY,
        t.CREATED_AT, t.UPDATED_AT,
    )

    private fun mapRow(record: Record): JobDefinitionRow = JobDefinitionRow(
        id = record.get(t.ID) ?: 0L,
        uuid = record.get(t.UUID) ?: "",
        displayName = record.get(t.DISPLAY_NAME),
        description = record.get(t.DESCRIPTION),
        handlerName = record.get(t.HANDLER_NAME) ?: "",
        kind = record.get(t.KIND) ?: "",
        cron = record.get(t.CRON),
        intervalMs = record.get(t.INTERVAL_MS),
        initialDelayMs = record.get(t.INITIAL_DELAY_MS),
        param = record.get(t.PARAM),
        retryCount = record.get(t.RETRY_COUNT) ?: 0,
        retryIntervalMs = record.get(t.RETRY_INTERVAL_MS) ?: 1000,
        triggerPolicy = record.get(t.TRIGGER_POLICY) ?: "",
        enabled = record.get(t.ENABLED) ?: true,
        logPolicy = record.get(t.LOG_POLICY) ?: "all",
        bizRef = record.get(t.BIZ_REF) ?: false,
        domainTag = record.get(t.DOMAIN_TAG),
        nextFireAt = record.get(t.NEXT_FIRE_AT),
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        createdAt = record.get(t.CREATED_AT),
        updatedAt = record.get(t.UPDATED_AT),
    )

    open fun insert(draft: JobDefinitionDraft): JobDefinitionRow {
        val id = snowflakeIdGenerator.nextId()
        val uuid = UuidUtils.generateV7()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.DISPLAY_NAME, draft.displayName)
            .set(t.DESCRIPTION, draft.description)
            .set(t.HANDLER_NAME, draft.handlerName)
            .set(t.KIND, draft.kind)
            .set(t.CRON, draft.cron)
            .set(t.INTERVAL_MS, draft.intervalMs)
            .set(t.INITIAL_DELAY_MS, draft.initialDelayMs)
            .set(t.PARAM, draft.param)
            .set(t.RETRY_COUNT, draft.retryCount)
            .set(t.RETRY_INTERVAL_MS, draft.retryIntervalMs)
            .set(t.TRIGGER_POLICY, draft.triggerPolicy)
            .set(t.ENABLED, draft.enabled)
            .set(t.LOG_POLICY, draft.logPolicy)
            .set(t.BIZ_REF, draft.bizRef)
            .set(t.DOMAIN_TAG, draft.domainTag)
            .set(t.CREATED_BY, draft.createdBy)
            .set(t.UPDATED_AT, LocalDateTime.now())
            .execute()
        return findByHandlerName(draft.handlerName)!!
    }

    open fun findByUuid(uuid: String): JobDefinitionRow? =
        dsl.select(*allFields).from(t).where(t.UUID.eq(uuid)).fetchOne(::mapRow)

    open fun findByHandlerName(handlerName: String): JobDefinitionRow? =
        dsl.select(*allFields).from(t).where(t.HANDLER_NAME.eq(handlerName)).fetchOne(::mapRow)

    open fun existsByHandlerName(handlerName: String): Boolean {
        val count: Int? = dsl.selectCount().from(t)
            .where(t.HANDLER_NAME.eq(handlerName))
            .fetchOne()?.value1()
        return (count ?: 0) > 0
    }

    /** 正本全量（reconciler 差分输入；定义量级小，不分页） */
    open fun findAll(): List<JobDefinitionRow> =
        dsl.select(*allFields).from(t).fetch(::mapRow)

    open fun page(
        extraCondition: Condition?,
        orderBy: List<SortField<*>>,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<JobDefinitionRow> {
        val condition = extraCondition ?: DSL.noCondition()
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::mapRow, *allFields)
    }

    /**
     * PATCH 局部更新（null = 不改）。词表列（log_policy/domain_tag）非空时写入；
     * updated_by/updated_at 恒写（操作人留痕）。
     */
    open fun patch(
        id: Long,
        updatedBy: String?,
        displayName: String? = null,
        description: String? = null,
        cron: String? = null,
        intervalMs: Long? = null,
        initialDelayMs: Long? = null,
        param: String? = null,
        retryCount: Int? = null,
        retryIntervalMs: Int? = null,
        enabled: Boolean? = null,
        logPolicy: String? = null,
        domainTag: String? = null,
        bizRef: Boolean? = null,
    ): Int {
        // jOOQ 步骤对象不可变：以恒写字段起步，逐步重赋值累积 SET 子句
        var step: UpdateSetMoreStep<*> = dsl.update(t)
            .set(t.UPDATED_BY, updatedBy)
            .set(t.UPDATED_AT, LocalDateTime.now())
        displayName?.let { step = step.set(t.DISPLAY_NAME, it) }
        description?.let { step = step.set(t.DESCRIPTION, it) }
        cron?.let { step = step.set(t.CRON, it) }
        intervalMs?.let { step = step.set(t.INTERVAL_MS, it) }
        initialDelayMs?.let { step = step.set(t.INITIAL_DELAY_MS, it) }
        param?.let { step = step.set(t.PARAM, it) }
        retryCount?.let { step = step.set(t.RETRY_COUNT, it) }
        retryIntervalMs?.let { step = step.set(t.RETRY_INTERVAL_MS, it) }
        enabled?.let { step = step.set(t.ENABLED, it) }
        logPolicy?.let { step = step.set(t.LOG_POLICY, it) }
        domainTag?.let { step = step.set(t.DOMAIN_TAG, it) }
        bizRef?.let { step = step.set(t.BIZ_REF, it) }
        return step.where(t.ID.eq(id)).execute()
    }

    /**
     * next_fire_at 回写（仅变化行调用——轮询写风暴护栏）。
     * 显式赋值可置空；不动 updated_at——投影不冒充正本变更。
     */
    open fun updateNextFireTime(id: Long, nextFireAt: LocalDateTime?): Int =
        dsl.update(t)
            .set(t.NEXT_FIRE_AT, nextFireAt)
            .where(t.ID.eq(id))
            .execute()
}
