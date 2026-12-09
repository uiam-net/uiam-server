package net.uiam.authz.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthzAccessRequests
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime

/**
 * 访问申请 Repository（access-request S7）。
 *
 * 治理留痕表：只插入与状态迁移（updateDecision），无软删。
 * 租户边界：RequestContext 哨兵 + 显式 tenant_id 谓词双保险。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
@Repository
open class AccessRequestRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = AuthzAccessRequests.AUTHZ_ACCESS_REQUESTS

    /** 申请行（仓储原始形态；Resp 组装与状态语义在服务层） */
    data class AccessRequestRow(
        val id: Long,
        val uuid: String,
        val tenantId: Long,
        val requesterMembershipId: Long,
        val requesterMembershipUuid: String,
        val requesterUsername: String,
        val roleId: Long,
        val roleUuid: String,
        val roleCode: String,
        val justification: String,
        val status: String,
        val approverMembershipId: Long?,
        val approverUsername: String?,
        val decisionNote: String?,
        val decidedAt: LocalDateTime?,
        val createdAt: LocalDateTime?,
        val targetSubjectType: String = "USER",
        val targetMembershipId: Long? = null,
        val targetMembershipUuid: String? = null,
        val expiresAt: LocalDateTime? = null,
        val revokedAt: LocalDateTime? = null,
    )

    private val allFields = arrayOf(
        t.ID, t.UUID, t.TENANT_ID, t.REQUESTER_MEMBERSHIP_ID, t.REQUESTER_MEMBERSHIP_UUID,
        t.REQUESTER_USERNAME, t.ROLE_ID, t.ROLE_UUID, t.ROLE_CODE, t.JUSTIFICATION,
        t.STATUS, t.APPROVER_MEMBERSHIP_ID, t.APPROVER_USERNAME, t.DECISION_NOTE,
        t.DECIDED_AT, t.CREATED_AT, t.UPDATED_AT,
        t.TARGET_SUBJECT_TYPE, t.TARGET_MEMBERSHIP_ID, t.TARGET_MEMBERSHIP_UUID,
        t.EXPIRES_AT, t.REVOKED_AT,
    )

    private fun mapRow(record: Record): AccessRequestRow = AccessRequestRow(
        id = record.get(t.ID) ?: 0L,
        uuid = record.get(t.UUID) ?: "",
        tenantId = record.get(t.TENANT_ID) ?: 0L,
        requesterMembershipId = record.get(t.REQUESTER_MEMBERSHIP_ID) ?: 0L,
        requesterMembershipUuid = record.get(t.REQUESTER_MEMBERSHIP_UUID) ?: "",
        requesterUsername = record.get(t.REQUESTER_USERNAME) ?: "",
        roleId = record.get(t.ROLE_ID) ?: 0L,
        roleUuid = record.get(t.ROLE_UUID) ?: "",
        roleCode = record.get(t.ROLE_CODE) ?: "",
        justification = record.get(t.JUSTIFICATION) ?: "",
        status = record.get(t.STATUS) ?: "",
        approverMembershipId = record.get(t.APPROVER_MEMBERSHIP_ID),
        approverUsername = record.get(t.APPROVER_USERNAME),
        decisionNote = record.get(t.DECISION_NOTE),
        decidedAt = record.get(t.DECIDED_AT),
        createdAt = record.get(t.CREATED_AT),
        targetSubjectType = record.get(t.TARGET_SUBJECT_TYPE) ?: "USER",
        targetMembershipId = record.get(t.TARGET_MEMBERSHIP_ID),
        targetMembershipUuid = record.get(t.TARGET_MEMBERSHIP_UUID),
        expiresAt = record.get(t.EXPIRES_AT),
        revokedAt = record.get(t.REVOKED_AT),
    )

    /** 插入申请（status 落 PENDING，时间由列默认/显式补齐） */
    open fun insert(
        tenantId: Long,
        requesterMembershipId: Long,
        requesterMembershipUuid: String,
        requesterUsername: String,
        roleId: Long,
        roleUuid: String,
        roleCode: String,
        justification: String,
        now: LocalDateTime,
        targetSubjectType: String = "USER",
        targetMembershipId: Long? = null,
        targetMembershipUuid: String? = null,
        expiresAt: LocalDateTime? = null,
    ): AccessRequestRow {
        val id = snowflakeIdGenerator.nextId()
        val uuid = UuidUtils.generateV7()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.TENANT_ID, tenantId)
            .set(t.REQUESTER_MEMBERSHIP_ID, requesterMembershipId)
            .set(t.REQUESTER_MEMBERSHIP_UUID, requesterMembershipUuid)
            .set(t.REQUESTER_USERNAME, requesterUsername)
            .set(t.ROLE_ID, roleId)
            .set(t.ROLE_UUID, roleUuid)
            .set(t.ROLE_CODE, roleCode)
            .set(t.JUSTIFICATION, justification)
            .set(t.STATUS, "PENDING")
            .set(t.TARGET_SUBJECT_TYPE, targetSubjectType)
            .set(t.TARGET_MEMBERSHIP_ID, targetMembershipId)
            .set(t.TARGET_MEMBERSHIP_UUID, targetMembershipUuid)
            .set(t.EXPIRES_AT, expiresAt)
            .set(t.CREATED_AT, now)
            .set(t.UPDATED_AT, now)
            .execute()
        // 本地构造返回行（值全部已知；避免为回读多打一查）
        return AccessRequestRow(
            id = id, uuid = uuid, tenantId = tenantId,
            requesterMembershipId = requesterMembershipId,
            requesterMembershipUuid = requesterMembershipUuid,
            requesterUsername = requesterUsername,
            roleId = roleId, roleUuid = roleUuid, roleCode = roleCode,
            justification = justification, status = "PENDING",
            approverMembershipId = null, approverUsername = null,
            decisionNote = null, decidedAt = null, createdAt = now,
            targetSubjectType = targetSubjectType,
            targetMembershipId = targetMembershipId,
            targetMembershipUuid = targetMembershipUuid,
            expiresAt = expiresAt,
            revokedAt = null,
        )
    }

    open fun findById(id: Long): AccessRequestRow? =
        dsl.select(*allFields).from(t).where(t.ID.eq(id)).fetchOne(::mapRow)

    open fun findByUuid(tenantId: Long, uuid: String): AccessRequestRow? =
        dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t))
            .and(t.UUID.eq(uuid))
            .fetchOne(::mapRow)

    /** 同租户同目标主体同角色是否已有 PENDING（应用级防重守卫） */
    open fun findPendingDuplicate(tenantId: Long, targetMembershipId: Long, roleId: Long): AccessRequestRow? =
        dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(
                t.TARGET_MEMBERSHIP_ID.eq(targetMembershipId)
                    .or(t.TARGET_MEMBERSHIP_ID.isNull.and(t.REQUESTER_MEMBERSHIP_ID.eq(targetMembershipId)))
            )
            .and(t.ROLE_ID.eq(roleId))
            .and(t.STATUS.eq("PENDING"))
            .limit(1)
            .fetchOne(::mapRow)

    /** JIT 到期清理后回写 revoked_at */
    open fun markExpiredJitRevoked(now: LocalDateTime): Int =
        dsl.update(t)
            .set(t.REVOKED_AT, now)
            .set(t.UPDATED_AT, now)
            .where(t.STATUS.eq("APPROVED"))
            .and(t.EXPIRES_AT.isNotNull)
            .and(t.EXPIRES_AT.le(now))
            .and(t.REVOKED_AT.isNull)
            .execute()

    /** 按申请人分页（用户面"我的申请"；filter/sort 编译产物由服务层传入） */
    open fun pageByRequester(
        tenantId: Long,
        requesterMembershipId: Long,
        extraCondition: Condition?,
        orderBy: List<SortField<*>>,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<AccessRequestRow> {
        val condition = t.TENANT_ID.eq(tenantId)
            .andTenantIdIfScoped(t)
            .and(t.REQUESTER_MEMBERSHIP_ID.eq(requesterMembershipId))
            .let { if (extraCondition == null) it else it.and(extraCondition) }
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::mapRow, *allFields)
    }

    /** 按租户分页（管理面；filter 编译产物在 SQL 下推保证分页正确） */
    open fun pageByTenant(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: List<SortField<*>>,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<AccessRequestRow> {
        val condition = t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t)
            .let { if (extraCondition == null) it else it.and(extraCondition) }
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::mapRow, *allFields)
    }

    /**
     * 状态迁移（PENDING → APPROVED/REJECTED/CANCELLED）：where 带 status=PENDING 乐观守卫，
     * 迁移失败（已被并发裁定）返回 null，调用方转为业务错误。
     */
    open fun updateDecision(
        id: Long,
        targetStatus: String,
        approverMembershipId: Long?,
        approverUsername: String?,
        decisionNote: String?,
        now: LocalDateTime,
    ): AccessRequestRow? {
        val updated = dsl.update(t)
            .set(t.STATUS, targetStatus)
            .set(t.APPROVER_MEMBERSHIP_ID, approverMembershipId)
            .set(t.APPROVER_USERNAME, approverUsername)
            .set(t.DECISION_NOTE, decisionNote)
            .set(t.DECIDED_AT, now)
            .set(t.UPDATED_AT, now)
            .where(t.ID.eq(id))
            .and(t.STATUS.eq("PENDING"))
            .execute()
        return if (updated > 0) findById(id) else null
    }
}
