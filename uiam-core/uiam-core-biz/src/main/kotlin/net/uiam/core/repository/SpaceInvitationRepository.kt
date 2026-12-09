package net.uiam.core.repository

import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.domain.entity.SpaceInvitationEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.db.tables.SpaceInvitations
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class SpaceInvitationRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = SpaceInvitations.SPACE_INVITATIONS
    private val table = t
    private val allFields = t.fields()

    // region Public methods

    open fun findSpaceInvitationByUuid(uuid: String): SpaceInvitationEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapSpaceInvitation)
    }

    open fun findSpaceInvitationByCode(code: String): SpaceInvitationEntity? {
        // 跨租户：公开的接受邀请流程，接受前 tenant/space 尚未知，需跨租户查询
        return runWithoutTenantFilter {
            dsl.select(*allFields)
                .from(table)
                .where(t.CODE.eq(code))
                .limit(1)
                .fetchOne(::mapSpaceInvitation)
        }
    }

    open fun listSpaceInvitationsBySpaceId(spaceId: Long): List<SpaceInvitationEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.SPACE_ID.eq(spaceId))
            .orderBy(t.CREATED_AT.desc())
            .fetch(::mapSpaceInvitation)
    }

    open fun insertSpaceInvitation(entity: SpaceInvitationEntity): Int {
        prepareSpaceInvitationForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.CODE, entity.code)
            .set(t.MEMBER_TYPE, entity.memberType)
            .set(t.EMAIL, entity.email)
            .set(t.MAX_USES, entity.maxUses)
            .set(t.USED_COUNT, entity.usedCount)
            .set(t.STATUS, entity.status)
            .set(t.EXPIRES_AT, toLocalDateTime(entity.expiresAt))
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun updateSpaceInvitation(entity: SpaceInvitationEntity): Int {
        return dsl.update(table)
            .set(t.UUID, entity.uuid)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.CODE, entity.code)
            .set(t.MEMBER_TYPE, entity.memberType)
            .set(t.EMAIL, entity.email)
            .set(t.MAX_USES, entity.maxUses)
            .set(t.USED_COUNT, entity.usedCount)
            .set(t.STATUS, entity.status)
            .set(t.EXPIRES_AT, toLocalDateTime(entity.expiresAt))
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .execute()
    }

    // endregion

    // region Private helpers

    private fun prepareSpaceInvitationForInsert(entity: SpaceInvitationEntity) {
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
    }

    private fun mapSpaceInvitation(record: Record): SpaceInvitationEntity {
        return SpaceInvitationEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            spaceId = record.get(t.SPACE_ID)
                ?: throw IllegalStateException("Space invitation space_id 为空"),
            tenantId = record.get(t.TENANT_ID)
                ?: throw IllegalStateException("Space invitation tenant_id 为空"),
            code = record.get(t.CODE)
                ?: throw IllegalStateException("Space invitation code 为空"),
            memberType = record.get(t.MEMBER_TYPE) ?: "staff",
            email = record.get(t.EMAIL),
            maxUses = record.get(t.MAX_USES) ?: 1,
            usedCount = record.get(t.USED_COUNT) ?: 0,
            status = record.get(t.STATUS) ?: 1,
            expiresAt = record.get(t.EXPIRES_AT)?.let(::toOffsetDateTime),
            createdBy = record.get(t.CREATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }

    // endregion
}
