package net.uiam.dept.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.dept.domain.entity.OrgMembershipRelationEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.OrgMembershipRelations
import net.uiam.core.repository.andTenantScoped
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class OrgMembershipRelationRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = OrgMembershipRelations.ORG_MEMBERSHIP_RELATIONS
    private val table = t
    private val allFields = t.fields()

    open fun countMembershipsByOrg(orgId: Long): Int {
        return dsl.fetchCount(
            dsl.selectDistinct(t.MEMBERSHIP_ID)
                .from(table)
                .where(t.ORG_ID.eq(orgId).andTenantScoped(t))
        )
    }

    open fun countMembershipsByTenant(tenantId: Long): Int {
        return dsl.fetchCount(
            dsl.selectDistinct(t.MEMBERSHIP_ID)
                .from(table)
                .where(t.TENANT_ID.eq(tenantId))
        )
    }

    open fun findMembershipIdsByOrg(orgId: Long, spaceId: Long): List<Long> {
        return dsl.select(t.MEMBERSHIP_ID)
            .from(table)
            .where(t.ORG_ID.eq(orgId))
            .and(t.SPACE_ID.eq(spaceId))
            .orderBy(t.SORT_ORDER.asc(), t.JOINED_AT.asc())
            .fetch(t.MEMBERSHIP_ID)
            .filterNotNull()
    }

    open fun findOrgIdsByMembership(membershipId: Long, spaceId: Long): List<Long> {
        return dsl.select(t.ORG_ID)
            .from(table)
            .where(t.MEMBERSHIP_ID.eq(membershipId))
            .and(t.SPACE_ID.eq(spaceId))
            .fetch(t.ORG_ID)
            .filterNotNull()
    }

    open fun listRelationsByMembership(membershipId: Long, spaceId: Long): List<OrgMembershipRelationEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.MEMBERSHIP_ID.eq(membershipId))
            .and(t.SPACE_ID.eq(spaceId))
            .fetch(::mapRelation)
    }

    /** [listRelationsByMembership] 的跨空间版：spaceId=null 时不过滤空间 */
    open fun listRelationsByMembershipCrossSpace(membershipId: Long): List<OrgMembershipRelationEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.MEMBERSHIP_ID.eq(membershipId))
            .fetch(::mapRelation)
    }

    /** 批量查询成员→组织关系（数据权限行过滤回填用；spaceId=null 时不过滤空间） */
    open fun listRelationsByMembershipIds(
        membershipIds: List<Long>,
        spaceId: Long? = null
    ): List<OrgMembershipRelationEntity> {
        if (membershipIds.isEmpty()) {
            return emptyList()
        }
        var condition: Condition = t.MEMBERSHIP_ID.`in`(membershipIds)
        if (spaceId != null) {
            condition = condition.and(t.SPACE_ID.eq(spaceId))
        }
        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .fetch(::mapRelation)
    }

    open fun findRelation(orgId: Long, membershipId: Long, spaceId: Long? = null): OrgMembershipRelationEntity? {
        var condition: Condition = t.ORG_ID.eq(orgId)
            .and(t.MEMBERSHIP_ID.eq(membershipId))
            .andTenantScoped(t)
        if (spaceId != null) {
            condition = condition.and(t.SPACE_ID.eq(spaceId))
        }
        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .limit(1)
            .fetchOne(::mapRelation)
    }

    open fun insertRelation(entity: OrgMembershipRelationEntity): Int {
        prepareRelationForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.ORG_ID, entity.orgId)
            .set(t.MEMBERSHIP_ID, entity.membershipId)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.IS_PRIMARY, entity.isPrimary)
            .set(t.POSITION_TITLE, entity.positionTitle)
            .set(t.SORT_ORDER, entity.sortOrder)
            .set(t.JOINED_AT, toLocalDateTime(entity.joinedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun updateRelation(entity: OrgMembershipRelationEntity): Int {
        return dsl.update(table)
            .set(t.ORG_ID, entity.orgId)
            .set(t.MEMBERSHIP_ID, entity.membershipId)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.IS_PRIMARY, entity.isPrimary)
            .set(t.POSITION_TITLE, entity.positionTitle)
            .set(t.SORT_ORDER, entity.sortOrder)
            .set(t.JOINED_AT, toLocalDateTime(entity.joinedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).andTenantScoped(t))
            .execute()
    }

    open fun deleteRelation(id: Long): Int {
        return dsl.deleteFrom(table)
            .where(t.ID.eq(id).andTenantScoped(t))
            .execute()
    }

    private fun prepareRelationForInsert(entity: OrgMembershipRelationEntity) {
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
        if (entity.joinedAt == null) {
            entity.joinedAt = now
        }
    }

    private fun mapRelation(record: Record): OrgMembershipRelationEntity {
        return OrgMembershipRelationEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            orgId = record.get(t.ORG_ID),
            membershipId = record.get(t.MEMBERSHIP_ID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            isPrimary = record.get(t.IS_PRIMARY) ?: false,
            positionTitle = record.get(t.POSITION_TITLE),
            sortOrder = record.get(t.SORT_ORDER) ?: 0,
            joinedAt = record.get(t.JOINED_AT)?.let(::toOffsetDateTime),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }
}
