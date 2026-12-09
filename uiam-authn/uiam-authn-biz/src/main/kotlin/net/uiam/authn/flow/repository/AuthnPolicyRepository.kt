package net.uiam.authn.flow.repository

import java.time.LocalDateTime
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.authn.flow.domain.entity.AuthnPolicyEntity
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthnPolicies
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition

/**
 * 认证策略（policy）Repository（17-authn-flow 域）
 *
 * 租户边界：显式 tenant_id 谓词 + RequestContext 哨兵（andTenantIdIfScoped）双保险。
 * 空间作用域与 authz_abac_policies 同语义：spaceId 非空 → 绑定空间 OR 租户全局
 * （space_id IS NULL），null → 不加空间谓词（租户全量）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Repository
open class AuthnPolicyRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    private val t = AuthnPolicies.AUTHN_POLICIES
    private val allFields = t.fields()

    /**
     * 按 uuid 查策略（未删除）
     */
    open fun findByUuid(uuid: String): AuthnPolicyEntity? {
        if (uuid.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(t)
            .where(t.UUID.eq(uuid).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapPolicy)
    }

    /**
     * 按 id 查策略（未删除）
     */
    open fun findById(id: Long): AuthnPolicyEntity? =
        dsl.select(*allFields)
            .from(t)
            .where(t.ID.eq(id).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapPolicy)

    /**
     * 插入策略（id/uuid/时间在仓储生成）
     */
    open fun insert(entity: AuthnPolicyEntity): AuthnPolicyEntity {
        val id = snowflakeIdGenerator.nextId()
        val uuid = entity.uuid ?: UuidUtils.generateV7()
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.NAME, entity.name)
            .set(t.MODE, entity.mode)
            .set(t.CONDITION, entity.condition)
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
    open fun update(entity: AuthnPolicyEntity): AuthnPolicyEntity {
        val now = LocalDateTime.now()
        dsl.update(t)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.NAME, entity.name)
            .set(t.MODE, entity.mode)
            .set(t.CONDITION, entity.condition)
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
     * 租户内策略分页（统一查询标准入口：软删 + 显式租户 + 注册表租户谓词）。
     *
     * [spaceId] 非空 → 绑定空间 OR 租户全局（space_id IS NULL）；
     * null → 不加空间谓词（租户全量）。
     * [q] 关键词命中 name 的 contains；本期管理面 list 只做 q + 分页
     * （RSQL filter/sort 未接，见 task-12 报告说明）。
     */
    open fun list(
        tenantId: Long,
        spaceId: Long? = null,
        q: String? = null,
        page: Long = 1,
        size: Long = 20,
    ): PageResult<AuthnPolicyEntity> {
        var condition: Condition = t.TENANT_ID.eq(tenantId)
            .and(t.DELETED_AT.isNull)
            .andTenantIdIfScoped(t)
        if (spaceId != null) {
            condition = condition.and(t.SPACE_ID.eq(spaceId).or(t.SPACE_ID.isNull))
        }
        rsqlKeywordCondition(q, t.NAME)?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, t.ID.desc(), page, size, ::mapPolicy, *allFields)
    }

    private fun mapPolicy(record: Record): AuthnPolicyEntity = AuthnPolicyEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        spaceId = record.get(t.SPACE_ID),
        name = record.get(t.NAME),
        mode = record.get(t.MODE) ?: "REQUIRE",
        condition = record.get(t.CONDITION),
        enabled = record.get(t.ENABLED) ?: true,
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        createdAt = record.get(t.CREATED_AT),
        updatedAt = record.get(t.UPDATED_AT),
        deletedAt = record.get(t.DELETED_AT),
    )
}
