package net.uiam.agent.approval.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AgentActionApprovals
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

data class AgentActionApprovalRecord(
    val id: Long = 0L,
    val uuid: String = "",
    val tenantId: Long = 0L,
    val agentId: Long? = null,
    val agentUuid: String? = null,
    val requesterMembershipId: Long = 0L,
    val requesterMembershipUuid: String = "",
    val onBehalfOfMembershipId: Long? = null,
    val onBehalfOfMembershipUuid: String? = null,
    val expectedApproverMembershipId: Long? = null,
    val toolName: String = "",
    val providerCode: String? = null,
    val actionArgsHash: String = "",
    val actionArgsSummary: String? = null,
    val reason: String? = null,
    val status: String = "PENDING",
    val approverRouting: String? = null,
    val approverMembershipId: Long? = null,
    val approverMembershipUuid: String? = null,
    val decisionNote: String? = null,
    val mandateTokenHash: String? = null,
    val mandateExpiresAt: OffsetDateTime? = null,
    val decidedAt: OffsetDateTime? = null,
    val consumedAt: OffsetDateTime? = null,
    val expiresAt: OffsetDateTime? = null,
    val createdAt: OffsetDateTime? = null
)

@Repository
open class AgentActionApprovalRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = AgentActionApprovals.AGENT_ACTION_APPROVALS

    private val fields = arrayOf(
        t.ID, t.UUID, t.TENANT_ID, t.AGENT_ID, t.AGENT_UUID,
        t.REQUESTER_MEMBERSHIP_ID, t.REQUESTER_MEMBERSHIP_UUID,
        t.ON_BEHALF_OF_MEMBERSHIP_ID, t.ON_BEHALF_OF_MEMBERSHIP_UUID,
        t.EXPECTED_APPROVER_MEMBERSHIP_ID, t.TOOL_NAME, t.PROVIDER_CODE,
        t.ACTION_ARGS_HASH, t.ACTION_ARGS_SUMMARY, t.REASON, t.STATUS,
        t.APPROVER_ROUTING,
        t.APPROVER_MEMBERSHIP_ID, t.APPROVER_MEMBERSHIP_UUID, t.DECISION_NOTE,
        t.MANDATE_TOKEN_HASH, t.MANDATE_EXPIRES_AT, t.DECIDED_AT,
        t.CONSUMED_AT, t.EXPIRES_AT, t.CREATED_AT
    )

    open fun insert(rec: AgentActionApprovalRecord): AgentActionApprovalRecord {
        val id = if (rec.id > 0L) rec.id else snowflakeIdGenerator.nextId()
        val uuid = rec.uuid.ifBlank { UuidUtils.generateV7() }
        val now = LocalDateTime.now(ZoneOffset.UTC)
        val expiresLocal = toLocal(rec.expiresAt) ?: now.plusMinutes(15)
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.TENANT_ID, rec.tenantId)
            .set(t.AGENT_ID, rec.agentId)
            .set(t.AGENT_UUID, rec.agentUuid)
            .set(t.REQUESTER_MEMBERSHIP_ID, rec.requesterMembershipId)
            .set(t.REQUESTER_MEMBERSHIP_UUID, rec.requesterMembershipUuid)
            .set(t.ON_BEHALF_OF_MEMBERSHIP_ID, rec.onBehalfOfMembershipId)
            .set(t.ON_BEHALF_OF_MEMBERSHIP_UUID, rec.onBehalfOfMembershipUuid)
            .set(t.EXPECTED_APPROVER_MEMBERSHIP_ID, rec.expectedApproverMembershipId)
            .set(t.TOOL_NAME, rec.toolName)
            .set(t.PROVIDER_CODE, rec.providerCode)
            .set(t.ACTION_ARGS_HASH, rec.actionArgsHash)
            .set(t.ACTION_ARGS_SUMMARY, rec.actionArgsSummary)
            .set(t.REASON, rec.reason)
            .set(t.STATUS, rec.status)
            .set(t.APPROVER_ROUTING, rec.approverRouting)
            .set(t.EXPIRES_AT, expiresLocal)
            .set(t.CREATED_AT, now)
            .set(t.UPDATED_AT, now)
            .execute()
        return rec.copy(id = id, uuid = uuid, expiresAt = toOffset(expiresLocal), createdAt = toOffset(now))
    }

    open fun findByUuid(tenantId: Long, uuid: String): AgentActionApprovalRecord? =
        dsl.select(*fields).from(t)
            .where(t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t))
            .and(t.UUID.eq(uuid))
            .fetchOne(::map)

    open fun findActivePending(
        tenantId: Long,
        requesterMembershipId: Long,
        agentId: Long?,
        toolName: String,
        actionArgsHash: String,
        now: LocalDateTime,
        onBehalfOfMembershipId: Long?
    ): AgentActionApprovalRecord? {
        var cond = t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t)
            .and(t.REQUESTER_MEMBERSHIP_ID.eq(requesterMembershipId))
            .and(t.TOOL_NAME.eq(toolName))
            .and(t.ACTION_ARGS_HASH.eq(actionArgsHash))
            .and(t.STATUS.eq("PENDING"))
            .and(t.EXPIRES_AT.gt(now))
        cond = if (agentId != null) cond.and(t.AGENT_ID.eq(agentId)) else cond.and(t.AGENT_ID.isNull)
        // Fix round 1：复用键含委托主体——委托请求不得复用非委托行，
        // 也不得复用为其他主体创建的行（routing/approver 语义按行隔离）。
        cond = if (onBehalfOfMembershipId != null) {
            cond.and(t.ON_BEHALF_OF_MEMBERSHIP_ID.eq(onBehalfOfMembershipId))
        } else {
            cond.and(t.ON_BEHALF_OF_MEMBERSHIP_ID.isNull)
        }
        return dsl.select(*fields).from(t).where(cond).limit(1).fetchOne(::map)
    }

    open fun findByMandateHash(tenantId: Long, mandateTokenHash: String): AgentActionApprovalRecord? =
        dsl.select(*fields).from(t)
            .where(t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t))
            .and(t.MANDATE_TOKEN_HASH.eq(mandateTokenHash))
            .limit(1)
            .fetchOne(::map)

    open fun approve(
        tenantId: Long,
        id: Long,
        approverMembershipId: Long,
        approverMembershipUuid: String,
        decisionNote: String?,
        mandateTokenHash: String,
        mandateExpiresAt: LocalDateTime,
        now: LocalDateTime
    ): Boolean = dsl.update(t)
        .set(t.STATUS, "APPROVED")
        .set(t.APPROVER_MEMBERSHIP_ID, approverMembershipId)
        .set(t.APPROVER_MEMBERSHIP_UUID, approverMembershipUuid)
        .set(t.DECISION_NOTE, decisionNote)
        .set(t.MANDATE_TOKEN_HASH, mandateTokenHash)
        .set(t.MANDATE_EXPIRES_AT, mandateExpiresAt)
        .set(t.DECIDED_AT, now)
        .set(t.UPDATED_AT, now)
        .where(t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t))
        .and(t.ID.eq(id))
        .and(t.STATUS.eq("PENDING"))
        .execute() > 0

    open fun reject(
        tenantId: Long,
        id: Long,
        approverMembershipId: Long,
        approverMembershipUuid: String,
        decisionNote: String?,
        now: LocalDateTime
    ): Boolean = dsl.update(t)
        .set(t.STATUS, "REJECTED")
        .set(t.APPROVER_MEMBERSHIP_ID, approverMembershipId)
        .set(t.APPROVER_MEMBERSHIP_UUID, approverMembershipUuid)
        .set(t.DECISION_NOTE, decisionNote)
        .set(t.DECIDED_AT, now)
        .set(t.UPDATED_AT, now)
        .where(t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t))
        .and(t.ID.eq(id))
        .and(t.STATUS.eq("PENDING"))
        .execute() > 0

    open fun consumeMandateAtomically(
        tenantId: Long,
        mandateTokenHash: String,
        toolName: String,
        actionArgsHash: String,
        now: LocalDateTime
    ): Boolean = dsl.update(t)
        .set(t.STATUS, "CONSUMED")
        .set(t.CONSUMED_AT, now)
        .set(t.UPDATED_AT, now)
        .where(t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t))
        .and(t.MANDATE_TOKEN_HASH.eq(mandateTokenHash))
        .and(t.STATUS.eq("APPROVED"))
        .and(t.TOOL_NAME.eq(toolName))
        .and(t.ACTION_ARGS_HASH.eq(actionArgsHash))
        .and(t.MANDATE_EXPIRES_AT.gt(now))
        .execute() > 0

    open fun pageByTenant(tenantId: Long, status: String?, page: Long, size: Long): PageResult<AgentActionApprovalRecord> {
        var cond = t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t)
        if (!status.isNullOrBlank()) {
            cond = cond.and(t.STATUS.eq(status.trim().uppercase()))
        }
        return dsl.pageSelect(t, cond, listOf(t.CREATED_AT.desc()), page, size, ::map, *fields)
    }

    open fun pageForApprover(
        tenantId: Long,
        membershipId: Long,
        status: String?,
        page: Long,
        size: Long
    ): PageResult<AgentActionApprovalRecord> {
        var cond = t.TENANT_ID.eq(tenantId).andTenantIdIfScoped(t)
            .and(
                t.EXPECTED_APPROVER_MEMBERSHIP_ID.eq(membershipId)
                    .or(t.ON_BEHALF_OF_MEMBERSHIP_ID.eq(membershipId))
            )
        if (!status.isNullOrBlank()) {
            cond = cond.and(t.STATUS.eq(status.trim().uppercase()))
        }
        return dsl.pageSelect(t, cond, listOf(t.CREATED_AT.desc()), page, size, ::map, *fields)
    }

    private fun map(r: Record): AgentActionApprovalRecord = AgentActionApprovalRecord(
        id = r.get(t.ID) ?: 0L,
        uuid = r.get(t.UUID) ?: "",
        tenantId = r.get(t.TENANT_ID) ?: 0L,
        agentId = r.get(t.AGENT_ID),
        agentUuid = r.get(t.AGENT_UUID),
        requesterMembershipId = r.get(t.REQUESTER_MEMBERSHIP_ID) ?: 0L,
        requesterMembershipUuid = r.get(t.REQUESTER_MEMBERSHIP_UUID) ?: "",
        onBehalfOfMembershipId = r.get(t.ON_BEHALF_OF_MEMBERSHIP_ID),
        onBehalfOfMembershipUuid = r.get(t.ON_BEHALF_OF_MEMBERSHIP_UUID),
        expectedApproverMembershipId = r.get(t.EXPECTED_APPROVER_MEMBERSHIP_ID),
        toolName = r.get(t.TOOL_NAME) ?: "",
        providerCode = r.get(t.PROVIDER_CODE),
        actionArgsHash = r.get(t.ACTION_ARGS_HASH) ?: "",
        actionArgsSummary = r.get(t.ACTION_ARGS_SUMMARY),
        reason = r.get(t.REASON),
        status = r.get(t.STATUS) ?: "PENDING",
        approverRouting = r.get(t.APPROVER_ROUTING),
        approverMembershipId = r.get(t.APPROVER_MEMBERSHIP_ID),
        approverMembershipUuid = r.get(t.APPROVER_MEMBERSHIP_UUID),
        decisionNote = r.get(t.DECISION_NOTE),
        mandateTokenHash = r.get(t.MANDATE_TOKEN_HASH),
        mandateExpiresAt = toOffset(r.get(t.MANDATE_EXPIRES_AT)),
        decidedAt = toOffset(r.get(t.DECIDED_AT)),
        consumedAt = toOffset(r.get(t.CONSUMED_AT)),
        expiresAt = toOffset(r.get(t.EXPIRES_AT)),
        createdAt = toOffset(r.get(t.CREATED_AT))
    )

    private fun toLocal(value: OffsetDateTime?): LocalDateTime? =
        value?.withOffsetSameInstant(ZoneOffset.UTC)?.toLocalDateTime()

    private fun toOffset(value: LocalDateTime?): OffsetDateTime? =
        value?.atOffset(ZoneOffset.UTC)
}
