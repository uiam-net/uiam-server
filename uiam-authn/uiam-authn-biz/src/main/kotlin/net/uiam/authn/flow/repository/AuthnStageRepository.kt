package net.uiam.authn.flow.repository

import java.time.LocalDateTime
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthnStages
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition

/**
 * 认证阶段（stage）Repository（17-authn-flow 域）
 *
 * 租户边界：显式 tenant_id 谓词 + RequestContext 哨兵（andTenantIdIfScoped）双保险。
 * [findById] 是执行面热路径（FlowBindingLoader 按 stage_id 逐个装载）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Repository
open class AuthnStageRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    private val t = AuthnStages.AUTHN_STAGES
    private val allFields = t.fields()

    /**
     * 按 uuid 查阶段（未删除）
     */
    open fun findByUuid(uuid: String): AuthnStageEntity? {
        if (uuid.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(t)
            .where(t.UUID.eq(uuid).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapStage)
    }

    /**
     * 按 id 查阶段（未删除）
     */
    open fun findById(id: Long): AuthnStageEntity? =
        dsl.select(*allFields)
            .from(t)
            .where(t.ID.eq(id).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapStage)

    /**
     * 插入阶段（id/uuid/时间在仓储生成）
     */
    open fun insert(entity: AuthnStageEntity): AuthnStageEntity {
        val id = snowflakeIdGenerator.nextId()
        val uuid = entity.uuid ?: UuidUtils.generateV7()
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.NAME, entity.name)
            .set(t.STAGE_TYPE, entity.stageType)
            .set(t.CONFIG, entity.config)
            .set(t.ENABLED, entity.enabled)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, now)
            .set(t.UPDATED_AT, now)
            .execute()
        entity.id = id
        entity.uuid = uuid
        if (entity.createdAt == null) {
            entity.createdAt = now
            entity.updatedAt = now
        }
        return entity
    }

    /**
     * 全量更新（按 id）
     */
    open fun update(entity: AuthnStageEntity): AuthnStageEntity {
        val now = LocalDateTime.now()
        dsl.update(t)
            .set(t.NAME, entity.name)
            .set(t.STAGE_TYPE, entity.stageType)
            .set(t.CONFIG, entity.config)
            .set(t.ENABLED, entity.enabled)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.UPDATED_AT, now)
            .where(t.ID.eq(entity.id).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .execute()
        entity.updatedAt = now
        return entity
    }

    /**
     * 软删
     */
    open fun softDelete(id: Long) {
        val now = LocalDateTime.now()
        dsl.update(t)
            .set(t.DELETED_AT, now)
            .set(t.UPDATED_AT, now)
            .where(t.ID.eq(id).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 租户内阶段分页（统一查询标准入口：软删 + 显式租户 + 注册表租户谓词）。
     *
     * [q] 关键词命中 name 的 contains；本期管理面 list 只做 q + 分页
     * （RSQL filter/sort 未接，见 task-12 报告说明）。
     */
    open fun list(tenantId: Long, q: String? = null, page: Long = 1, size: Long = 20): PageResult<AuthnStageEntity> {
        var condition: Condition = t.TENANT_ID.eq(tenantId)
            .and(t.DELETED_AT.isNull)
            .andTenantIdIfScoped(t)
        rsqlKeywordCondition(q, t.NAME)?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, t.ID.desc(), page, size, ::mapStage, *allFields)
    }

    private fun mapStage(record: Record): AuthnStageEntity = AuthnStageEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        name = record.get(t.NAME),
        stageType = record.get(t.STAGE_TYPE) ?: "",
        config = record.get(t.CONFIG),
        enabled = record.get(t.ENABLED) ?: true,
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        createdAt = record.get(t.CREATED_AT),
        updatedAt = record.get(t.UPDATED_AT),
        deletedAt = record.get(t.DELETED_AT),
    )
}
