package net.uiam.dept.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.OrgOrganizations
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.dept.domain.entity.OrganizationEntity
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class OrganizationRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = OrgOrganizations.ORG_ORGANIZATIONS
    private val table = t
    private val allFields = t.fields()

    open fun insertOrganization(entity: OrganizationEntity): Int {
        prepareOrganizationForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.PARENT_ID, entity.parentId)
            .set(t.TYPE, entity.type?.name)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.LEADER_ID, entity.leaderId)
            .set(t.PARENT_PATH, entity.parentPath)
            .set(t.TREE_PATH, entity.treePath)
            .set(t.PATH, entity.path)
            .set(t.LEVEL, entity.level)
            .set(t.SORT_ORDER, entity.sortOrder)
            .set(t.QUOTA_USERS, entity.quotaMaxUsers)
            .set(t.QUOTA_SPACES, entity.quotaMaxDepts)
            .set(t.STATUS, entity.status?.toShort())
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.DELETED_BY, entity.deletedBy?.toLongOrNull())
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .execute()
    }

    open fun updateOrganization(entity: OrganizationEntity): Int {
        return dsl.update(table)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.PARENT_ID, entity.parentId)
            .set(t.TYPE, entity.type?.name)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.LEADER_ID, entity.leaderId)
            .set(t.PARENT_PATH, entity.parentPath)
            .set(t.TREE_PATH, entity.treePath)
            .set(t.PATH, entity.path)
            .set(t.LEVEL, entity.level)
            .set(t.SORT_ORDER, entity.sortOrder)
            .set(t.QUOTA_USERS, entity.quotaMaxUsers)
            .set(t.QUOTA_SPACES, entity.quotaMaxDepts)
            .set(t.STATUS, entity.status?.toShort())
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.DELETED_BY, entity.deletedBy?.toLongOrNull())
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .execute()
    }

    open fun findOrganizationById(id: Long): OrganizationEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapOrganization)
    }

    open fun findOrganizationByUuid(uuid: String): OrganizationEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapOrganization)
    }

    open fun findOrganizationByCode(tenantId: Long, code: String): OrganizationEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.CODE.eq(code))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapOrganization)
    }

    open fun listOrganizationsByTenant(tenantId: Long): List<OrganizationEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(activeOrganizationCondition().and(t.TENANT_ID.eq(tenantId)))
            .orderBy(t.PATH.asc(), t.SORT_ORDER.asc())
            .fetch(::mapOrganization)
    }

    open fun listChildren(parentId: Long): List<OrganizationEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(activeOrganizationCondition().and(t.PARENT_ID.eq(parentId)).andTenantIdIfScoped(t))
            .orderBy(t.SORT_ORDER.asc(), t.CREATED_AT.asc())
            .fetch(::mapOrganization)
    }

    open fun listDescendants(path: String, excludeId: Long): List<OrganizationEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(activeOrganizationCondition().and(t.PATH.like("$path%")).andTenantIdIfScoped(t))
            .and(t.ID.ne(excludeId))
            .orderBy(t.PATH.asc(), t.SORT_ORDER.asc())
            .fetch(::mapOrganization)
    }

    open fun listAncestors(ids: List<Long>): List<OrganizationEntity> {
        if (ids.isEmpty()) {
            return emptyList()
        }
        return dsl.select(*allFields)
            .from(table)
            .where(activeOrganizationCondition().and(t.ID.`in`(ids)).andTenantIdIfScoped(t))
            .orderBy(t.PATH.asc())
            .fetch(::mapOrganization)
    }

    /** 批量解析组织内部 ID → uuid（数据权限行过滤回填用） */
    open fun findOrganizationUuidsByIds(ids: List<Long>): Map<Long, String> {
        if (ids.isEmpty()) {
            return emptyMap()
        }
        return dsl.select(t.ID, t.UUID)
            .from(table)
            .where(t.ID.`in`(ids).andTenantIdIfScoped(t))
            .fetch { record ->
                val id = record.get(t.ID)
                val uuid = record.get(t.UUID)
                if (id != null && uuid != null) id to uuid else null
            }
            .filterNotNull()
            .toMap()
    }

    open fun countCodeConflicts(tenantId: Long, code: String, excludeId: Long? = null): Int {
        var condition = activeOrganizationCondition()
            .and(t.TENANT_ID.eq(tenantId))
            .and(t.CODE.eq(code))
        if (excludeId != null) {
            condition = condition.and(t.ID.ne(excludeId))
        }
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(condition)
        )
    }

    open fun updateDescendantsPath(oldPath: String, newPath: String, levelDelta: Int): Int {
        val oldPathLength = oldPath.length + 1
        return dsl.update(table)
            .set(t.PATH, DSL.concat(DSL.inline(newPath), DSL.substring(t.PATH, oldPathLength)))
            .set(t.LEVEL, t.LEVEL.add(levelDelta))
            .where(activeOrganizationCondition().and(t.PATH.like("$oldPath%")).andTenantIdIfScoped(t))
            .and(t.PATH.ne(oldPath))
            .execute()
    }

    open fun countOrganizations(tenantId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(activeOrganizationCondition().and(t.TENANT_ID.eq(tenantId)))
        )
    }

    open fun countActiveOrganizations(tenantId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(
                    activeOrganizationCondition()
                        .and(t.TENANT_ID.eq(tenantId))
                        .and(t.STATUS.eq(1.toShort()))
                )
        )
    }

    open fun countRootOrganizations(tenantId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(
                    activeOrganizationCondition()
                        .and(t.TENANT_ID.eq(tenantId))
                        .and(t.PARENT_ID.isNull)
                )
        )
    }

    open fun countChildOrganizations(parentId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(activeOrganizationCondition().and(t.PARENT_ID.eq(parentId)).andTenantIdIfScoped(t))
        )
    }

    open fun countLeafOrganizations(tenantId: Long): Int {
        val childAlias = DSL.table(DSL.name("child_org"))
        val childParentIdField = DSL.field(DSL.name("child_org", "parent_id"), Long::class.java)
        val childDeletedAtField = DSL.field(DSL.name("child_org", "deleted_at"), LocalDateTime::class.java)
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(activeOrganizationCondition().and(t.TENANT_ID.eq(tenantId)))
                .andNotExists(
                    dsl.selectOne()
                        .from(childAlias)
                        .where(childParentIdField.eq(t.ID))
                        .and(childDeletedAtField.isNull)
                )
        )
    }

    open fun countOrganizationsByType(tenantId: Long): Map<String, Int> {
        return dsl.select(t.TYPE, DSL.count())
            .from(table)
            .where(activeOrganizationCondition().and(t.TENANT_ID.eq(tenantId)))
            .groupBy(t.TYPE)
            .fetch()
            .associate { record ->
                (record.get(t.TYPE) ?: "") to ((record.get(1, Long::class.java) ?: 0L).toInt())
            }
    }

    open fun findMaxLevel(tenantId: Long): Int? {
        return dsl.select(DSL.max(t.LEVEL))
            .from(table)
            .where(activeOrganizationCondition().and(t.TENANT_ID.eq(tenantId)))
            .fetchOne(0, Int::class.java)
    }

    private fun prepareOrganizationForInsert(entity: OrganizationEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        if (entity.createdAt == null) {
            entity.createdAt = now
        }
        if (entity.updatedAt == null) {
            entity.updatedAt = entity.createdAt ?: now
        }
    }

    private fun activeOrganizationCondition(): Condition = t.DELETED_AT.isNull

    private fun mapOrganization(record: Record): OrganizationEntity {
        return OrganizationEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            parentId = record.get(t.PARENT_ID),
            type = OrganizationTypeEnum.fromString(record.get(t.TYPE)),
            code = record.get(t.CODE),
            name = record.get(t.NAME),
            description = record.get(t.DESCRIPTION),
            leaderId = record.get(t.LEADER_ID),
            parentPath = record.get(t.PARENT_PATH),
            treePath = record.get(t.TREE_PATH),
            path = record.get(t.PATH),
            level = record.get(t.LEVEL),
            sortOrder = record.get(t.SORT_ORDER),
            quotaMaxUsers = record.get(t.QUOTA_USERS),
            quotaMaxDepts = record.get(t.QUOTA_SPACES),
            status = record.get(t.STATUS)?.toInt(),
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime),
            deletedBy = record.get(t.DELETED_BY)?.toString()
        )
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }
}
