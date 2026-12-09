package net.uiam.dept.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.IdentityGroupMembers
import net.uiam.db.tables.IdentityGroups
import net.uiam.db.tables.IdentityMemberships
import net.uiam.dept.domain.entity.UserGroupMemberEntity
import net.uiam.dept.domain.resp.UserGroupMemberResp
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class UserGroupMemberRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    // 三张表分别用别名引用，避免 join 时字段歧义
    private val gm = IdentityGroupMembers.IDENTITY_GROUP_MEMBERS
    private val g = IdentityGroups.IDENTITY_GROUPS
    private val m = IdentityMemberships.IDENTITY_MEMBERSHIPS

    /**
     * 反查：给定 userId 返回其所属的所有 user-group id（spec 3.1 一期反查）。
     *
     * 直接基于 [IdentityGroupMembers.IDENTITY_GROUP_MEMBERS] 表按 [IdentityGroupMembers.USER_ID]
     * 过滤，返回 [IdentityGroupMembers.USER_GROUP_ID]。供 AppVisibilityService 解析 GROUP 主体策略。
     */
    open fun findGroupIdsByUserId(userId: Long): List<Long> {
        return dsl.select(gm.USER_GROUP_ID)
            .from(gm)
            .where(gm.USER_ID.eq(userId))
            .fetch(gm.USER_GROUP_ID)
            .filterNotNull()
    }

    open fun deleteMembersByGroupId(groupId: Long): Int {
        return dsl.deleteFrom(gm)
            .where(gm.USER_GROUP_ID.eq(groupId))
            .execute()
    }

    open fun findMember(groupId: Long, userId: Long): UserGroupMemberEntity? {
        return dsl.select(*gm.fields())
            .from(gm)
            .where(gm.USER_GROUP_ID.eq(groupId))
            .and(gm.USER_ID.eq(userId))
            .fetchOne(::mapGroupMember)
    }

    open fun insertMember(entity: UserGroupMemberEntity): Int {
        prepareMemberForInsert(entity)
        return dsl.insertInto(gm)
            .set(gm.ID, entity.id)
            .set(gm.UUID, entity.uuid)
            .set(gm.TENANT_ID, entity.tenantId)
            .set(gm.USER_GROUP_ID, entity.userGroupId)
            .set(gm.USER_ID, entity.userId)
            .set(gm.IS_LEADER, entity.isLeader)
            .set(gm.JOINED_AT, toLocalDateTime(entity.joinedAt))
            .set(gm.CREATED_BY, entity.createdBy)
            .set(gm.CREATED_AT, toLocalDateTime(entity.createdAt))
            .execute()
    }

    open fun deleteMember(groupId: Long, userId: Long): Int {
        return dsl.deleteFrom(gm)
            .where(gm.USER_GROUP_ID.eq(groupId))
            .and(gm.USER_ID.eq(userId))
            .execute()
    }

    open fun listMembersWithUserInfo(groupId: Long): List<UserGroupMemberResp> {
        return dsl.select(
            gm.UUID,
            gm.ID,
            g.UUID,
            gm.USER_GROUP_ID,
            m.UUID,
            gm.USER_ID,
            m.USERNAME,
            m.DISPLAY_NAME,
            gm.IS_LEADER,
            gm.JOINED_AT
        )
            .from(gm)
            .join(g).on(g.ID.eq(gm.USER_GROUP_ID))
            .leftJoin(m).on(m.ID.eq(gm.USER_ID))
            .where(gm.USER_GROUP_ID.eq(groupId))
            .and(g.DELETED_AT.isNull)
            .and(m.DELETED_AT.isNull)
            .orderBy(gm.JOINED_AT.desc())
            .fetch { record ->
                UserGroupMemberResp(
                    id = record.get(gm.UUID),
                    internalId = record.get(gm.ID),
                    userGroupId = record.get(g.UUID),
                    internalUserGroupId = record.get(gm.USER_GROUP_ID),
                    userId = record.get(m.UUID),
                    internalUserId = record.get(gm.USER_ID),
                    userName = record.get(m.USERNAME),
                    userDisplayName = record.get(m.DISPLAY_NAME),
                    isLeader = record.get(gm.IS_LEADER),
                    joinedAt = record.get(gm.JOINED_AT)
                )
            }
    }

    private fun prepareMemberForInsert(entity: UserGroupMemberEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        if (entity.joinedAt == null) {
            entity.joinedAt = now
        }
        if (entity.createdAt == null) {
            entity.createdAt = now
        }
    }

    private fun mapGroupMember(record: Record): UserGroupMemberEntity {
        return UserGroupMemberEntity(
            id = record.get(gm.ID),
            uuid = record.get(gm.UUID),
            tenantId = record.get(gm.TENANT_ID),
            userGroupId = record.get(gm.USER_GROUP_ID),
            userId = record.get(gm.USER_ID),
            isLeader = record.get(gm.IS_LEADER) ?: false,
            joinedAt = record.get(gm.JOINED_AT)?.let(::toOffsetDateTime),
            createdBy = record.get(gm.CREATED_BY),
            createdAt = record.get(gm.CREATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }
}
