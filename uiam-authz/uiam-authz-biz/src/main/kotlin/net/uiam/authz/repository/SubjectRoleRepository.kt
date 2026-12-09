package net.uiam.authz.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.entity.SubjectRoleEntity
import net.uiam.authz.domain.enums.RoleSourceEnum
import net.uiam.authz.domain.enums.RoleTypeEnum
import net.uiam.authz.domain.enums.SubjectTypeEnum
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.core.repository.andTenantScoped
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.AuthzRoles
import net.uiam.db.tables.AuthzSubjectRoles
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 主体角色关联数据访问层
 *
 * 覆盖 SubjectRole 的核心 CRUD 和角色加载。
 */
@Repository
open class SubjectRoleRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val srT = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
    private val srTable = srT
    private val srFields = srT.fields()

    private val roleT = AuthzRoles.AUTHZ_ROLES

    // identity_group_members 未在当前模块生成类型安全表，沿用基于 DSL.name 的别名查询
    private val groupMemberGroupIdField = DSL.field(DSL.name("identity_group_members", "user_group_id"), Long::class.java)
    private val groupMemberUserIdField = DSL.field(DSL.name("identity_group_members", "user_id"), Long::class.java)
    private val groupMembersTable = DSL.table("identity_group_members")

    open fun insert(entity: SubjectRoleEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(srTable)
            .set(srT.ID, entity.id)
            .set(srT.UUID, entity.uuid)
            .set(srT.TENANT_ID, entity.tenantId)
            .set(srT.SUBJECT_TYPE, entity.subjectType?.name)
            .set(srT.SUBJECT_ID, entity.subjectId)
            .set(srT.ROLE_ID, entity.roleId)
            .set(srT.SOURCE_TYPE, entity.sourceType?.name)
            .set(srT.SOURCE_ORG_ID, entity.sourceOrgId)
            .set(srT.USER_ID, entity.userId)
            .set(srT.SPACE_ID, entity.spaceId)
            .set(srT.EXPIRES_AT, toLocalDateTime(entity.expiresAt))
            .set(srT.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(srT.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(srT.CREATED_BY, entity.createdBy)
            .execute()
    }

    open fun batchInsert(list: List<SubjectRoleEntity>): Int {
        if (list.isEmpty()) {
            return 0
        }

        list.forEach(::prepareForInsert)

        val insert = dsl.insertInto(
            srTable,
            srT.ID,
            srT.UUID,
            srT.TENANT_ID,
            srT.SUBJECT_TYPE,
            srT.SUBJECT_ID,
            srT.ROLE_ID,
            srT.SOURCE_TYPE,
            srT.SOURCE_ORG_ID,
            srT.USER_ID,
            srT.SPACE_ID,
            srT.EXPIRES_AT,
            srT.CREATED_AT,
            srT.UPDATED_AT,
            srT.CREATED_BY
        )
        list.forEach { entity ->
            insert.values(
                entity.id,
                entity.uuid,
                entity.tenantId,
                entity.subjectType?.name,
                entity.subjectId,
                entity.roleId,
                entity.sourceType?.name,
                entity.sourceOrgId,
                entity.userId,
                entity.spaceId,
                toLocalDateTime(entity.expiresAt),
                toLocalDateTime(entity.createdAt),
                toLocalDateTime(entity.updatedAt),
                entity.createdBy
            )
        }
        return insert.execute()
    }

    open fun deleteBySubjectAndRole(
        subjectType: SubjectTypeEnum,
        subjectId: Long,
        roleId: Long,
        sourceType: String,
        sourceOrgId: Long?,
        spaceId: Long? = null
    ): Int {
        var delete = dsl.deleteFrom(srTable)
            .where(srT.SUBJECT_TYPE.eq(subjectType.name).andTenantIdIfScoped(srT))
            .and(srT.SUBJECT_ID.eq(subjectId))
            .and(srT.ROLE_ID.eq(roleId))
            .and(srT.SOURCE_TYPE.eq(sourceType))

        delete = if (sourceOrgId != null) {
            delete.and(srT.SOURCE_ORG_ID.eq(sourceOrgId))
        } else {
            delete.and(srT.SOURCE_ORG_ID.isNull)
        }
        delete = if (spaceId != null) {
            delete.and(srT.SPACE_ID.eq(spaceId))
        } else {
            delete.and(srT.SPACE_ID.isNull)
        }

        return delete.execute()
    }

    /** 查询已到期的 JIT 临时角色绑定（跨租户扫描，仅供后台到期回收任务使用）。 */
    open fun findExpiredBindings(now: LocalDateTime, limit: Int = 500): List<SubjectRoleEntity> =
        dsl.selectFrom(srTable)
            .where(srT.EXPIRES_AT.isNotNull)
            .and(srT.EXPIRES_AT.le(now))
            .and(srT.DELETED_AT.isNull)
            .limit(limit)
            .fetch(::mapSubjectRole)

    open fun deleteById(id: Long): Int =
        dsl.deleteFrom(srTable)
            .where(srT.ID.eq(id))
            .execute()

    open fun deleteBySubjectRole(subjectType: SubjectTypeEnum, subjectId: Long, roleId: Long): Int {
        return dsl.deleteFrom(srTable)
            .where(srT.SUBJECT_TYPE.eq(subjectType.name).andTenantScoped(srT))
            .and(srT.SUBJECT_ID.eq(subjectId))
            .and(srT.ROLE_ID.eq(roleId))
            .execute()
    }

    open fun checkUserHasRole(userId: Long, roleId: Long, spaceId: Long? = null): Int {
        var query = dsl.selectCount()
            .from(srTable)
            .where(srT.USER_ID.eq(userId).andTenantIdIfScoped(srT))
            .and(srT.ROLE_ID.eq(roleId))

        query = if (spaceId != null) {
            query.and(srT.SPACE_ID.eq(spaceId))
        } else {
            query.and(srT.SPACE_ID.isNull)
        }

        return query.fetchOne(0, Int::class.java) ?: 0
    }

    open fun findRoleIdsByUser(userId: Long): List<Long> {
        return dsl.selectDistinct(srT.ROLE_ID)
            .from(srTable)
            .where(srT.SUBJECT_ID.eq(userId).andTenantScoped(srTable))
            .and(srT.SUBJECT_TYPE.`in`(SubjectTypeEnum.DIRECT_ROLE_SUBJECT_TYPES.map { it.name }))
            .and(srT.USER_ID.eq(userId))
            .fetch(srT.ROLE_ID)
            .filterNotNull()
    }

    open fun selectAllEffectiveRoles(userId: Long): List<RoleEntity> {
        val nowUtc = LocalDateTime.now(java.time.ZoneOffset.UTC)
        val directRoleIds = dsl.select(srT.ROLE_ID)
            .from(srTable)
            .where(srT.USER_ID.eq(userId).and(heldBindingCondition(srTable)))
            .and(srT.SOURCE_TYPE.eq(RoleSourceEnum.DIRECT.name))
            .and(srT.SUBJECT_TYPE.`in`(SubjectTypeEnum.DIRECT_ROLE_SUBJECT_TYPES.map { it.name }))
            .and(srT.EXPIRES_AT.isNull.or(srT.EXPIRES_AT.gt(nowUtc)))

        val groupRoleIds = dsl.select(srT.ROLE_ID)
            .from(srTable)
            .join(groupMembersTable).on(groupMemberGroupIdField.eq(srT.SUBJECT_ID))
            .where(srT.SUBJECT_TYPE.eq(SubjectTypeEnum.GROUP.name).and(heldBindingCondition(srTable)))
            .and(groupMemberUserIdField.eq(userId))
            .and(srT.EXPIRES_AT.isNull.or(srT.EXPIRES_AT.gt(nowUtc)))

        return dsl.selectDistinct(*roleT.fields())
            .from(roleT)
            .where(roleT.ID.`in`(directRoleIds.union(groupRoleIds)))
            .and(roleT.DELETED_AT.isNull)
            .fetch(::mapRole)
    }

    open fun selectDirectUserRoles(userId: Long, spaceId: Long? = null): List<RoleEntity> {
        var query = dsl.select(*roleT.fields())
            .from(srTable)
            .join(roleT).on(roleT.ID.eq(srT.ROLE_ID))
            .where(srT.USER_ID.eq(userId).andTenantIdIfScoped(srTable))
            .and(srT.SOURCE_TYPE.eq(RoleSourceEnum.DIRECT.name))
            .and(srT.SUBJECT_TYPE.`in`(SubjectTypeEnum.DIRECT_ROLE_SUBJECT_TYPES.map { it.name }))
            .and(roleT.DELETED_AT.isNull)

        query = if (spaceId != null) {
            query.and(srT.SPACE_ID.eq(spaceId))
        } else {
            query.and(srT.SPACE_ID.isNull)
        }

        return query.fetch(::mapRole)
    }

    open fun selectUsersByRole(roleId: Long): List<Long> {
        return dsl.selectDistinct(srT.USER_ID)
            .from(srTable)
            .where(srT.ROLE_ID.eq(roleId).andTenantScoped(srT))
            .and(srT.SUBJECT_TYPE.eq(SubjectTypeEnum.USER.name))
            .and(srT.USER_ID.isNotNull)
            .fetch(srT.USER_ID)
            .filterNotNull()
    }

    open fun selectOrganizationsByRole(roleId: Long): List<Long> {
        return dsl.selectDistinct(srT.SOURCE_ORG_ID)
            .from(srTable)
            .where(srT.ROLE_ID.eq(roleId).andTenantScoped(srT))
            .and(srT.SOURCE_TYPE.eq(RoleSourceEnum.ORGANIZATION.name))
            .and(srT.SOURCE_ORG_ID.isNotNull)
            .fetch(srT.SOURCE_ORG_ID)
            .filterNotNull()
    }

    open fun selectGroupRelationsByRole(roleId: Long): List<SubjectRoleEntity> {
        return dsl.select(*srFields)
            .from(srTable)
            .where(srT.ROLE_ID.eq(roleId).andTenantScoped(srT))
            .and(srT.SUBJECT_TYPE.eq(SubjectTypeEnum.GROUP.name))
            .fetch(::mapSubjectRole)
    }

    open fun findGroupRoleRelations(groupId: Long): List<SubjectRoleEntity> {
        return dsl.select(*srFields)
            .from(srTable)
            .where(srT.SUBJECT_TYPE.eq(SubjectTypeEnum.GROUP.name).andTenantScoped(srT))
            .and(srT.SUBJECT_ID.eq(groupId))
            .fetch(::mapSubjectRole)
    }

    open fun countByRoleId(roleId: Long): Int {
        return dsl.selectCount()
            .from(srTable)
            .where(srT.ROLE_ID.eq(roleId).andTenantScoped(srT))
            .fetchOne(0, Int::class.java) ?: 0
    }

    /**
     * 统计角色下的"直接主体"绑定数（USER + MACHINE，P1）。
     *
     * 用于角色删除前的占用检查。比 [selectUsersByRole] 更准确——后者只数 USER，
     * 会漏掉 MACHINE 持有者，导致 under-count bug（误允许删除仍有机器绑定的角色）。
     * GROUP/ORGANIZATION 不在此列，它们由各自的占用检查单独覆盖。
     */
    /**
     * 持有关系的空间谓词（2026-09-17 语义修复）：
     * 直接角色绑定行可能是租户全局（space_id NULL），持有判定必须
     * `space_id IS NULL OR space_id = 当前空间`——严格等值会把全局绑定在
     * 带空间上下文的请求下全部排除（基数计数 0 / 去重失效 / SSD 与权限判定失明）。
     */
    private fun heldBindingCondition(table: org.jooq.Table<*>): org.jooq.Condition {
        val tenantPredicate = org.jooq.impl.DSL.trueCondition().andTenantIdIfScoped(table)
        val spaceId = net.uiam.core.context.RequestContext.getSpaceId()
        val spaceField = table.field("SPACE_ID", Long::class.java)
        val spacePredicate: org.jooq.Condition = if (spaceId != null && spaceField != null) {
            spaceField.isNull.or(spaceField.eq(spaceId))
        } else {
            org.jooq.impl.DSL.trueCondition()
        }
        return tenantPredicate.and(spacePredicate)
    }

    open fun countDirectSubjectsByRole(roleId: Long): Int {
        return dsl.selectCount()
            .from(srTable)
            .where(srT.ROLE_ID.eq(roleId).and(heldBindingCondition(srTable)))
            .and(srT.SUBJECT_TYPE.`in`(SubjectTypeEnum.DIRECT_ROLE_SUBJECT_TYPES.map { it.name }))
            .fetchOne(0, Int::class.java) ?: 0
    }

    open fun findUserIdsByRoleId(roleId: Long): Set<Long> {
        return selectUsersByRole(roleId).toSet()
    }

    /**
     * 成员的直接角色分配行（legacy ERP sidecar bridge）：`authz_subject_roles.id` 按 `role_id` 键控。
     *
     * 口径：SUBJECT_TYPE='USER'、SOURCE_TYPE='DIRECT'、SOURCE_ORG_ID IS NULL，
     * 空间谓词（spaceId 非空等值 / 为空 IS NULL，与 deleteBySubjectAndRole 同形），
     * 租户哨兵 [andTenantIdIfScoped]。供源端托管分配行锁（ROLE_ASSIGNMENT）与
     * replaceUserRoles 的「托管分配不删不重建」过滤使用。
     */
    open fun findDirectAssignmentRowIds(subjectId: Long, spaceId: Long?): Map<Long, Long> {
        var query = dsl.select(srT.ROLE_ID, srT.ID)
            .from(srTable)
            .where(srT.SUBJECT_TYPE.eq(SubjectTypeEnum.USER.name).andTenantIdIfScoped(srTable))
            .and(srT.SUBJECT_ID.eq(subjectId))
            .and(srT.SOURCE_TYPE.eq(RoleSourceEnum.DIRECT.name))
            .and(srT.SOURCE_ORG_ID.isNull)
        query = if (spaceId != null) {
            query.and(srT.SPACE_ID.eq(spaceId))
        } else {
            query.and(srT.SPACE_ID.isNull)
        }
        return query.fetch { record ->
            val roleId = record.get(srT.ROLE_ID)
            val rowId = record.get(srT.ID)
            if (roleId != null && rowId != null) roleId to rowId else null
        }.filterNotNull().toMap()
    }

    open fun findByRoleAndUserIds(roleId: Long, userIds: List<Long>): List<SubjectRoleEntity> {
        val normalized = userIds.distinct()
        if (normalized.isEmpty()) {
            return emptyList()
        }

        return dsl.select(*srFields)
            .from(srTable)
            .where(srT.ROLE_ID.eq(roleId).and(heldBindingCondition(srTable)))
            .and(srT.USER_ID.`in`(normalized))
            .and(srT.SUBJECT_TYPE.eq(SubjectTypeEnum.USER.name))
            .fetch(::mapSubjectRole)
    }

    private fun mapRole(record: Record): RoleEntity {
        return RoleEntity(
            id = record.get(roleT.ID),
            uuid = record.get(roleT.UUID),
            tenantId = record.get(roleT.TENANT_ID),
            code = record.get(roleT.CODE),
            name = record.get(roleT.NAME),
            description = record.get(roleT.DESCRIPTION),
            type = record.get(roleT.TYPE) ?: RoleTypeEnum.CUSTOM.code,
            level = record.get(roleT.LEVEL) ?: 1,
            parentRoleId = record.get(roleT.PARENT_ROLE_ID),
            allPermissionsScope = record.get(roleT.ALL_PERMISSIONS_SCOPE),
            isBuiltin = record.get(roleT.IS_BUILTIN) ?: false,
            status = record.get(roleT.STATUS)?.toInt() ?: 1,
            deletedAt = record.get(roleT.DELETED_AT)?.let(::toOffsetDateTime),
            createdAt = record.get(roleT.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(roleT.UPDATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun mapSubjectRole(record: Record): SubjectRoleEntity {
        return SubjectRoleEntity(
            id = record.get(srT.ID),
            uuid = record.get(srT.UUID),
            tenantId = record.get(srT.TENANT_ID),
            subjectType = SubjectTypeEnum.fromString(record.get(srT.SUBJECT_TYPE)),
            subjectId = record.get(srT.SUBJECT_ID),
            roleId = record.get(srT.ROLE_ID),
            sourceType = RoleSourceEnum.fromString(record.get(srT.SOURCE_TYPE)),
            sourceOrgId = record.get(srT.SOURCE_ORG_ID),
            userId = record.get(srT.USER_ID),
            spaceId = record.get(srT.SPACE_ID),
            expiresAt = record.get(srT.EXPIRES_AT)?.let(::toOffsetDateTime),
            createdAt = record.get(srT.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(srT.UPDATED_AT)?.let(::toOffsetDateTime),
            createdBy = record.get(srT.CREATED_BY)
        )
    }

    private fun prepareForInsert(entity: SubjectRoleEntity) {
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

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
