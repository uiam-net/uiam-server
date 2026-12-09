package net.uiam.authn.flow.repository

import java.time.LocalDateTime
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.authn.flow.domain.entity.AuthnAppFlowBindingEntity
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthnAppFlowBindings
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils

/**
 * 应用-流程绑定 Repository（17-authn-flow 域）
 *
 * 一行 = 应用在某用途（designation）下的目标流程指向，DB 约束
 * `uk_authn_app_flow`（application_id, designation）唯一——因此
 * [deleteByApplication] 为物理删除，保证"解绑后重绑"不会撞唯一约束；
 * 行映射查询一律带软删过滤。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Repository
open class AuthnAppFlowBindingRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    private val t = AuthnAppFlowBindings.AUTHN_APP_FLOW_BINDINGS
    private val allFields = t.fields()

    /**
     * 查应用在某用途下绑定的流程（无绑定返回 null，调用方回退 designation 默认流程）
     */
    open fun findByApplication(appId: Long, designation: String): AuthnAppFlowBindingEntity? =
        dsl.select(*allFields)
            .from(t)
            .where(
                t.APPLICATION_ID.eq(appId)
                    .and(t.DESIGNATION.eq(designation))
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .limit(1)
            .fetchOne(::mapBinding)

    /**
     * 插入绑定（id/uuid/时间在仓储生成）
     */
    open fun insert(entity: AuthnAppFlowBindingEntity): AuthnAppFlowBindingEntity {
        val id = snowflakeIdGenerator.nextId()
        val uuid = entity.uuid ?: UuidUtils.generateV7()
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.APPLICATION_ID, entity.applicationId)
            .set(t.DESIGNATION, entity.designation)
            .set(t.FLOW_SLUG, entity.flowSlug)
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
     * 删除应用在某用途下的绑定（物理删除：uk(application_id, designation)
     * 含软删行，软删会阻塞解绑后重绑路径）
     */
    open fun deleteByApplication(appId: Long, designation: String) {
        dsl.deleteFrom(t)
            .where(
                t.APPLICATION_ID.eq(appId)
                    .and(t.DESIGNATION.eq(designation))
                    .andTenantIdIfScoped(t)
            )
            .execute()
    }

    private fun mapBinding(record: Record): AuthnAppFlowBindingEntity = AuthnAppFlowBindingEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        applicationId = record.get(t.APPLICATION_ID),
        designation = record.get(t.DESIGNATION) ?: "AUTHENTICATION",
        flowSlug = record.get(t.FLOW_SLUG) ?: "",
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        createdAt = record.get(t.CREATED_AT),
        updatedAt = record.get(t.UPDATED_AT),
        deletedAt = record.get(t.DELETED_AT),
    )
}
