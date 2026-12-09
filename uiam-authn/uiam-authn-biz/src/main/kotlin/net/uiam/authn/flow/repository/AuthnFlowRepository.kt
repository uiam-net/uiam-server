package net.uiam.authn.flow.repository

import java.time.LocalDateTime
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.authn.flow.domain.entity.AuthnFlowEntity
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthnFlows
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition

/**
 * 认证流程（flow）Repository（17-authn-flow 域）
 *
 * 租户边界：显式 tenant_id 谓词 + RequestContext 哨兵（andTenantIdIfScoped）双保险。
 * 系统内置流程（tenant_id=0 且 system=true）经 [findSystemBySlug] 单独解析，
 * "租户流程优先、系统回退"由调用方组合（[findByTenantAndSlug] 为 null 时再查系统流程）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Repository
open class AuthnFlowRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    private val t = AuthnFlows.AUTHN_FLOWS
    private val allFields = t.fields()

    /**
     * 按租户 + slug 查流程（未删除；tenantId=0 系统回退由调用方组合）
     */
    open fun findByTenantAndSlug(tenantId: Long, slug: String): AuthnFlowEntity? =
        dsl.select(*allFields)
            .from(t)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.SLUG.eq(slug))
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .limit(1)
            .fetchOne(::mapFlow)

    /**
     * 按 uuid 查流程（未删除；管理面 CRUD 入口）
     */
    open fun findByUuid(uuid: String): AuthnFlowEntity? {
        if (uuid.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(t)
            .where(t.UUID.eq(uuid).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapFlow)
    }

    /**
     * 按租户 + slug 查流程（**不过滤 DELETED_AT**，Task 12 裁决：
     * uk(tenant_id, slug) 不含软删列，创建/改 slug 前的服务层预检必须能看见
     * 软删历史行，否则撞 DB 唯一约束裸 500）
     */
    open fun findByTenantAndSlugAny(tenantId: Long, slug: String): AuthnFlowEntity? =
        dsl.select(*allFields)
            .from(t)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.SLUG.eq(slug))
                    .andTenantIdIfScoped(t)
            )
            .limit(1)
            .fetchOne(::mapFlow)

    /**
     * 按 slug 查系统内置流程（tenant_id=0 且 system=true，跨租户共享）
     */
    open fun findSystemBySlug(slug: String): AuthnFlowEntity? =
        dsl.select(*allFields)
            .from(t)
            .where(
                t.TENANT_ID.eq(0L)
                    .and(t.SLUG.eq(slug))
                    .and(t.DELETED_AT.isNull)
                    .and(t.SYSTEM.isTrue)
            )
            .limit(1)
            .fetchOne(::mapFlow)

    /**
     * 插入流程（id/uuid/时间在仓储生成）
     */
    open fun insert(entity: AuthnFlowEntity): AuthnFlowEntity {
        val id = snowflakeIdGenerator.nextId()
        val uuid = entity.uuid ?: UuidUtils.generateV7()
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SLUG, entity.slug)
            .set(t.NAME, entity.name)
            .set(t.DESIGNATION, entity.designation)
            .set(t.ENABLED, entity.enabled)
            .set(t.SYSTEM, entity.system)
            .set(t.DESCRIPTION, entity.description)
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
    open fun update(entity: AuthnFlowEntity): AuthnFlowEntity {
        val now = LocalDateTime.now()
        dsl.update(t)
            .set(t.SLUG, entity.slug)
            .set(t.NAME, entity.name)
            .set(t.DESIGNATION, entity.designation)
            .set(t.ENABLED, entity.enabled)
            .set(t.SYSTEM, entity.system)
            .set(t.DESCRIPTION, entity.description)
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
     * 租户内流程分页（统一查询标准入口：软删 + 显式租户 + 注册表租户谓词）。
     *
     * [q] 关键词命中 slug/name 的 contains（OR）；本期管理面 list 只做 q + 分页
     * （RSQL filter/sort 未接，见 task-12 报告说明）。
     */
    open fun list(tenantId: Long, q: String? = null, page: Long = 1, size: Long = 20): PageResult<AuthnFlowEntity> {
        var condition: Condition = t.TENANT_ID.eq(tenantId)
            .and(t.DELETED_AT.isNull)
            .andTenantIdIfScoped(t)
        rsqlKeywordCondition(q, t.SLUG, t.NAME)?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, t.ID.desc(), page, size, ::mapFlow, *allFields)
    }

    private fun mapFlow(record: Record): AuthnFlowEntity = AuthnFlowEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        slug = record.get(t.SLUG),
        name = record.get(t.NAME),
        designation = record.get(t.DESIGNATION) ?: "AUTHENTICATION",
        enabled = record.get(t.ENABLED) ?: true,
        system = record.get(t.SYSTEM) ?: false,
        description = record.get(t.DESCRIPTION),
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        createdAt = record.get(t.CREATED_AT),
        updatedAt = record.get(t.UPDATED_AT),
        deletedAt = record.get(t.DELETED_AT),
    )
}
