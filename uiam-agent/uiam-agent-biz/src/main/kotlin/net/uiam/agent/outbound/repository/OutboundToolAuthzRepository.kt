package net.uiam.agent.outbound.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AgentToolAuthorizations
import net.uiam.db.tables.AuthzPermissions
import net.uiam.db.tables.AuthzRolePermissions
import net.uiam.db.tables.AuthzRoles
import net.uiam.db.tables.AuthzSubjectRoles
import net.uiam.db.tables.IdentityIdentities
import net.uiam.db.tables.IdentityMemberships
import net.uiam.db.tables.OrgMembershipRelations
import net.uiam.db.tables.OrgOrganizations
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

data class OutboundToolAuthzRecord(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var toolName: String? = null,
    var agentId: Long? = null,
    var subjectType: String? = null,
    var subjectId: Long? = null,
    var effect: String? = null,
    var outboundProviderCode: String? = null,
    var status: Int = 1,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var createdAt: OffsetDateTime? = null
)

@Repository
open class OutboundToolAuthzRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = AgentToolAuthorizations.AGENT_TOOL_AUTHORIZATIONS

    open fun nextId(): Long = snowflakeIdGenerator.nextId()

    open fun findByUuid(uuid: String): OutboundToolAuthzRecord? =
        dsl.select(*t.fields())
            .from(t)
            .where(t.UUID.eq(uuid).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::map)

    open fun pageByTenant(
        tenantId: Long,
        pageNum: Long,
        pageSize: Long,
        toolName: String? = null,
        effect: String? = null,
    ): PageResult<OutboundToolAuthzRecord> {
        var condition: Condition = t.TENANT_ID.eq(tenantId).and(t.DELETED_AT.isNull)
        toolName?.trim()?.takeIf { it.isNotEmpty() }?.let { condition = condition.and(t.TOOL_NAME.eq(it)) }
        effect?.trim()?.takeIf { it.isNotEmpty() }?.let { condition = condition.and(t.EFFECT.eq(it.uppercase())) }
        return dsl.pageSelect(
            t,
            condition,
            listOf(t.CREATED_AT.desc(), t.ID.desc()),
            pageNum,
            pageSize,
            ::map,
            *t.fields()
        )
    }

    open fun insert(entity: OutboundToolAuthzRecord) {
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.TOOL_NAME, entity.toolName)
            .set(t.AGENT_ID, entity.agentId)
            .set(t.SUBJECT_TYPE, entity.subjectType)
            .set(t.SUBJECT_ID, entity.subjectId)
            .set(t.EFFECT, entity.effect)
            .set(t.OUTBOUND_PROVIDER_CODE, entity.outboundProviderCode)
            .set(t.STATUS, entity.status.toShort())
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, now)
            .set(t.UPDATED_AT, now)
            .execute()
    }

    open fun softDelete(id: Long, deletedBy: Long?) {
        val now = LocalDateTime.now()
        dsl.update(t)
            .set(t.DELETED_AT, now)
            .set(t.UPDATED_AT, now)
            .set(t.UPDATED_BY, deletedBy)
            .set(t.STATUS, 0.toShort())
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 查询命中的显式工具授权规则（USER / ROLE / ORGANIZATION × 具体工具或 *）。
     */
    open fun findMatchingRules(
        tenantId: Long,
        toolName: String,
        agentId: Long?,
        membershipId: Long,
        roleIds: Set<Long>,
        orgIds: Set<Long>
    ): List<OutboundToolAuthzRecord> {
        val subjectConditions = mutableListOf<Condition>(
            t.SUBJECT_TYPE.eq("USER").and(t.SUBJECT_ID.eq(membershipId))
        )
        if (roleIds.isNotEmpty()) {
            subjectConditions += t.SUBJECT_TYPE.eq("ROLE").and(t.SUBJECT_ID.`in`(roleIds))
        }
        if (orgIds.isNotEmpty()) {
            subjectConditions += t.SUBJECT_TYPE.eq("ORGANIZATION").and(t.SUBJECT_ID.`in`(orgIds))
        }
        val subjectMatch = subjectConditions.reduce(Condition::or)
        val agentMatch = if (agentId != null) {
            t.AGENT_ID.isNull.or(t.AGENT_ID.eq(agentId))
        } else {
            t.AGENT_ID.isNull
        }
        return dsl.select(*t.fields())
            .from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.STATUS.eq(1.toShort()))
            .and(t.DELETED_AT.isNull)
            .and(t.TOOL_NAME.`in`(toolName, "*"))
            .and(agentMatch)
            .and(subjectMatch)
            .fetch(::map)
    }

    /** 加载目标员工的角色 ID 集合（M2M 代查隔离，绝不读 SecurityContext）。 */
    open fun findRoleIdsByMembership(tenantId: Long, membershipId: Long): Set<Long> {
        val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
        return dsl.select(sr.ROLE_ID)
            .from(sr)
            .where(sr.TENANT_ID.eq(tenantId))
            .and(sr.SUBJECT_ID.eq(membershipId))
            .and(sr.SUBJECT_TYPE.eq("USER"))
            .and(sr.DELETED_AT.isNull)
            .fetch(sr.ROLE_ID)
            .filterNotNull()
            .toSet()
    }

    /** 加载目标员工的组织 ID 集合。 */
    open fun findOrgIdsByMembership(tenantId: Long, membershipId: Long): Set<Long> {
        val rel = OrgMembershipRelations.ORG_MEMBERSHIP_RELATIONS
        return dsl.select(rel.ORG_ID)
            .from(rel)
            .where(rel.TENANT_ID.eq(tenantId))
            .and(rel.MEMBERSHIP_ID.eq(membershipId))
            .fetch(rel.ORG_ID)
            .filterNotNull()
            .toSet()
    }

    /** 加载目标员工的有效 PERM_* 权限集合（M2M 代查隔离，Spec §8.2）。 */
    open fun findPermissionCodesByMembership(tenantId: Long, membershipId: Long): Set<String> {
        val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
        val rp = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS
        val p = AuthzPermissions.AUTHZ_PERMISSIONS
        return dsl.selectDistinct(p.CODE)
            .from(sr)
            .join(rp).on(sr.ROLE_ID.eq(rp.ROLE_ID))
            .join(p).on(rp.PERMISSION_ID.eq(p.ID))
            .where(sr.TENANT_ID.eq(tenantId))
            .and(sr.SUBJECT_ID.eq(membershipId))
            .and(sr.SUBJECT_TYPE.eq("USER"))
            .and(sr.DELETED_AT.isNull)
            .and(rp.DELETED_AT.isNull)
            .and(p.DELETED_AT.isNull)
            .and(p.STATUS.eq(1.toShort()))
            .fetch(p.CODE)
            .filterNotNull()
            .map { "PERM_$it" }
            .toSet()
    }

    /**
     * 按 uuid 解析在册且启用中的成员 id（Task 9 起追加 status=1 过滤：
     * 禁用员工与彻底查无同等对待为「不可解析」；禁用 ≠ 不存在的区分由
     * [findMembershipStatusByUuid] 在内核门禁处完成）。
     */
    open fun resolveMembershipIdByUuid(tenantId: Long, membershipUuid: String): Long? {
        val im = IdentityMemberships.IDENTITY_MEMBERSHIPS
        return dsl.select(im.ID)
            .from(im)
            .where(im.TENANT_ID.eq(tenantId))
            .and(im.UUID.eq(membershipUuid))
            .and(im.DELETED_AT.isNull)
            .and(im.STATUS.eq(1))
            .limit(1)
            .fetchOne(im.ID)
    }

    /**
     * 成员内部 id → 自然人 identity uuid（Task 10 PDP `data_scope.subject_identity_uuid`
     * 解析源；identity_memberships.identity_id → identity_identities.uuid）。
     *
     * `identity_identities` 是全局人员表（`TenantScopedTables` TENANT_NULLABLE_EXCEPTION，
     * `tenant_id` 恒 0），不携带租户谓词；membershipId 已由调用方在租户内解析。
     * 服务账号无自然人行时返回 null——调用方据此不发射 data_scope（fail-closed）。
     */
    open fun resolveIdentityUuidByMembershipId(membershipId: Long): String? {
        val im = IdentityMemberships.IDENTITY_MEMBERSHIPS
        val ii = IdentityIdentities.IDENTITY_IDENTITIES
        return dsl.select(ii.UUID)
            .from(im)
            .join(ii).on(im.IDENTITY_ID.eq(ii.ID))
            .where(im.ID.eq(membershipId))
            .and(ii.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(ii.UUID)
    }

    /**
     * 按 uuid 直查成员状态（Task 9 PDP 实时吊销门禁；不过滤 status）。
     * 返回 null = uuid 查无（或已软删）；非 1 = 在册但禁用——两者区分专用。
     * （identity_memberships.status 为 INTEGER 列，jOOQ 映射 Int。）
     */
    open fun findMembershipStatusByUuid(tenantId: Long, membershipUuid: String): Int? {
        val im = IdentityMemberships.IDENTITY_MEMBERSHIPS
        return dsl.select(im.STATUS)
            .from(im)
            .where(im.TENANT_ID.eq(tenantId))
            .and(im.UUID.eq(membershipUuid))
            .and(im.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(im.STATUS)
    }

    /**
     * 批量解析角色 uuid → 角色 id（Task 9 受限 PAT 裁切；租户谓词与
     * [resolveRoleIdByUuid] 一致，租户角色与系统级（tenant_id=0）角色均可命中）。
     */
    open fun resolveRoleIdsByUuids(tenantId: Long, roleUuids: Collection<String>): Set<Long> {
        if (roleUuids.isEmpty()) return emptySet()
        val r = AuthzRoles.AUTHZ_ROLES
        return dsl.select(r.ID)
            .from(r)
            .where(r.UUID.`in`(roleUuids))
            .and(r.TENANT_ID.eq(tenantId).or(r.TENANT_ID.eq(0L)))
            .and(r.DELETED_AT.isNull)
            .fetch(r.ID)
            .filterNotNull()
            .toSet()
    }

    /**
     * 按角色 id 集合派生有效 PERM_* 权限码（Task 9 受限 PAT 裁切专用）：
     * 只经 role_permissions × permissions 联接，权限行须启用且未软删；
     * 租户谓词与 [resolveRoleIdsByUuids] 同一语义（`tenant_id = ? OR tenant_id = 0`）——
     * 裁切角色集可含系统级角色，其权限行不得被租户谓词漏掉（fix round 1）；
     * 谓词可移植（IN + 等值），MySQL / PostgreSQL 双库一致。
     */
    open fun findPermissionCodesByRoleIds(tenantId: Long, roleIds: Set<Long>): List<String> {
        if (roleIds.isEmpty()) return emptyList()
        val rp = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS
        val p = AuthzPermissions.AUTHZ_PERMISSIONS
        return dsl.selectDistinct(p.CODE)
            .from(rp)
            .join(p).on(rp.PERMISSION_ID.eq(p.ID))
            .where(rp.TENANT_ID.eq(tenantId).or(rp.TENANT_ID.eq(0L)))
            .and(rp.ROLE_ID.`in`(roleIds))
            .and(rp.DELETED_AT.isNull)
            .and(p.DELETED_AT.isNull)
            .and(p.STATUS.eq(1.toShort()))
            .fetch(p.CODE)
            .filterNotNull()
            .map { "PERM_$it" }
    }

    open fun resolveRoleIdByUuid(tenantId: Long, roleUuid: String): Long? {
        val r = AuthzRoles.AUTHZ_ROLES
        return dsl.select(r.ID)
            .from(r)
            .where(r.UUID.eq(roleUuid))
            .and(r.TENANT_ID.eq(tenantId).or(r.TENANT_ID.eq(0L)))
            .and(r.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(r.ID)
    }

    open fun resolveOrgIdByUuid(tenantId: Long, orgUuid: String): Long? {
        val o = OrgOrganizations.ORG_ORGANIZATIONS
        return dsl.select(o.ID)
            .from(o)
            .where(o.TENANT_ID.eq(tenantId))
            .and(o.UUID.eq(orgUuid))
            .and(o.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(o.ID)
    }

    open fun resolveSubjectUuid(subjectType: String, subjectId: Long): String? = when (subjectType) {
        "USER" -> {
            val im = IdentityMemberships.IDENTITY_MEMBERSHIPS
            dsl.select(im.UUID).from(im).where(im.ID.eq(subjectId)).limit(1).fetchOne(im.UUID)
        }
        "ROLE" -> {
            val r = AuthzRoles.AUTHZ_ROLES
            dsl.select(r.UUID).from(r).where(r.ID.eq(subjectId)).limit(1).fetchOne(r.UUID)
        }
        "ORGANIZATION" -> {
            val o = OrgOrganizations.ORG_ORGANIZATIONS
            dsl.select(o.UUID).from(o).where(o.ID.eq(subjectId)).limit(1).fetchOne(o.UUID)
        }
        else -> null
    }

    open fun map(record: Record): OutboundToolAuthzRecord = OutboundToolAuthzRecord(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        toolName = record.get(t.TOOL_NAME),
        agentId = record.get(t.AGENT_ID),
        subjectType = record.get(t.SUBJECT_TYPE),
        subjectId = record.get(t.SUBJECT_ID),
        effect = record.get(t.EFFECT),
        outboundProviderCode = record.get(t.OUTBOUND_PROVIDER_CODE),
        status = (record.get(t.STATUS) ?: 1.toShort()).toInt(),
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        createdAt = record.get(t.CREATED_AT)?.atOffset(ZoneOffset.UTC)
    )
}
