package net.uiam.metadata.attribute.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.metadata.attribute.domain.entity.AttributeRolePermissionEntity
import net.uiam.db.tables.MetadataAttributeRolePermissions
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 扩展属性角色权限仓储（identity_custom_field_role_permissions）。
 *
 * 语义约定（区别于软删表）：
 * - 物理删除表：无 deleted_at，无软删谓词 —— "无行 = 继承字段默认(可见+可编辑)"
 * - 删除即 `dsl.deleteFrom`（物理删），deleteByFieldId 供字段删除时级联清理
 * - upsert = 应用层先 select 再 insert/update，不使用 DB 级 ON CONFLICT /
 *   ON DUPLICATE KEY 语法 —— MySQL/PostgreSQL 双库兼容
 * - 显式 tenantId/spaceId 参数条件基线（tenant_id = ? and space_id = ?），
 *   不依赖 RequestContext
 *
 * 模板同 [AttributeRepository]：prepareForInsert 回填 snowflake id + createdAt
 * （本表无 uuid 列）、手写 Record -> Entity 映射（LocalDateTime <-> OffsetDateTime）。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Repository
open class AttributeRolePermissionRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = MetadataAttributeRolePermissions.METADATA_ATTRIBUTE_ROLE_PERMISSIONS

    private val table = t
    private val allFields = t.fields()

    // ================================ Queries ================================

    /**
     * 单字段的全部角色覆盖行。
     */
    open fun listByFieldId(tenantId: Long, spaceId: Long, fieldId: Long): List<AttributeRolePermissionEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(baseline(tenantId, spaceId))
            .and(t.FIELD_ID.eq(fieldId))
            .fetch(::mapPermission)
    }

    /**
     * 按角色集合过滤的覆盖行（角色详情页批量读取）。
     */
    open fun listByFieldAndRoles(
        tenantId: Long,
        spaceId: Long,
        fieldId: Long,
        roleIds: Collection<Long>
    ): List<AttributeRolePermissionEntity> {
        if (roleIds.isEmpty()) return emptyList()
        return dsl.select(*allFields)
            .from(table)
            .where(baseline(tenantId, spaceId))
            .and(t.FIELD_ID.eq(fieldId))
            .and(t.ROLE_ID.`in`(roleIds))
            .fetch(::mapPermission)
    }

    // ================================ Mutations ================================

    /**
     * 按 (tenant, space, field, role) upsert：存在则 update visible/editable，否则 insert。
     * 应用层 select-then-write，返回受影响行数。
     */
    open fun upsert(entity: AttributeRolePermissionEntity): Int {
        val existing = dsl.select(t.ID)
            .from(table)
            .where(keyCondition(entity))
            .limit(1)
            .fetchOne()

        return if (existing != null) {
            dsl.update(table)
                .set(t.VISIBLE, entity.visible)
                .set(t.EDITABLE, entity.editable)
                .where(keyCondition(entity))
                .execute()
        } else {
            prepareForInsert(entity)
            dsl.insertInto(table)
                .set(t.ID, entity.id)
                .set(t.TENANT_ID, entity.tenantId)
                .set(t.SPACE_ID, entity.spaceId)
                .set(t.FIELD_ID, entity.fieldId)
                .set(t.ROLE_ID, entity.roleId)
                .set(t.VISIBLE, entity.visible)
                .set(t.EDITABLE, entity.editable)
                .set(t.CREATED_BY, entity.createdBy)
                .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
                .execute()
        }
    }

    /**
     * 物理删单条覆盖行（"恢复继承字段默认"路径）。
     */
    open fun deleteByFieldAndRole(tenantId: Long, spaceId: Long, fieldId: Long, roleId: Long): Int {
        return dsl.deleteFrom(table)
            .where(baseline(tenantId, spaceId))
            .and(t.FIELD_ID.eq(fieldId))
            .and(t.ROLE_ID.eq(roleId))
            .execute()
    }

    /**
     * 物理删字段全部覆盖行（字段删除时级联清理）。
     */
    open fun deleteByFieldId(tenantId: Long, spaceId: Long, fieldId: Long): Int {
        return dsl.deleteFrom(table)
            .where(baseline(tenantId, spaceId))
            .and(t.FIELD_ID.eq(fieldId))
            .execute()
    }

    // ================================ Private Helpers ================================

    /**
     * 显式 tenant/space 参数查询的条件基线（本表无 deleted_at，无软删谓词）。
     */
    private fun baseline(tenantId: Long, spaceId: Long): Condition {
        return t.TENANT_ID.eq(tenantId)
            .and(t.SPACE_ID.eq(spaceId))
    }

    /**
     * (tenant, space, field, role) 四列业务键条件。
     */
    private fun keyCondition(entity: AttributeRolePermissionEntity): Condition {
        return t.TENANT_ID.eq(entity.tenantId)
            .and(t.SPACE_ID.eq(entity.spaceId))
            .and(t.FIELD_ID.eq(entity.fieldId))
            .and(t.ROLE_ID.eq(entity.roleId))
    }

    private fun prepareForInsert(entity: AttributeRolePermissionEntity) {
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.createdAt == null) {
            entity.createdAt = OffsetDateTime.now()
        }
    }

    private fun mapPermission(record: Record): AttributeRolePermissionEntity {
        return AttributeRolePermissionEntity(
            id = record.get(t.ID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            fieldId = record.get(t.FIELD_ID),
            roleId = record.get(t.ROLE_ID),
            visible = record.get(t.VISIBLE) ?: true,
            editable = record.get(t.EDITABLE) ?: true,
            createdBy = record.get(t.CREATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
