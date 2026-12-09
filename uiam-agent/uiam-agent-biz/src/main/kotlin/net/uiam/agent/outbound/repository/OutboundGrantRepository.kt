package net.uiam.agent.outbound.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AgentOutboundGrants
import net.uiam.db.tables.IdentityMemberships
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

data class OutboundGrantRecord(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var providerId: Long? = null,
    var membershipId: Long? = null,
    var agentId: Long? = null,
    var agentScopeId: Long = 0L,
    var accessTokenEncrypted: String? = null,
    var refreshTokenEncrypted: String? = null,
    var tokenType: String = "Bearer",
    var grantedScopes: String? = null,
    var expiresAt: OffsetDateTime? = null,
    var externalAccountId: String? = null,
    var status: String = "ACTIVE",
    var lastRefreshedAt: OffsetDateTime? = null,
    var lastUsedAt: OffsetDateTime? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null
)

@Repository
open class OutboundGrantRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = AgentOutboundGrants.AGENT_OUTBOUND_GRANTS

    open fun nextId(): Long = snowflakeIdGenerator.nextId()

    open fun findByUuid(uuid: String): OutboundGrantRecord? =
        dsl.select(*t.fields())
            .from(t)
            .where(t.UUID.eq(uuid).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::map)

    open fun findActiveOrAny(
        tenantId: Long,
        providerId: Long,
        membershipId: Long,
        agentScopeId: Long
    ): OutboundGrantRecord? =
        dsl.select(*t.fields())
            .from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.PROVIDER_ID.eq(providerId))
            .and(t.MEMBERSHIP_ID.eq(membershipId))
            .and(t.AGENT_SCOPE_ID.eq(agentScopeId))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)

    open fun listByMembership(tenantId: Long, membershipId: Long): List<OutboundGrantRecord> =
        dsl.select(*t.fields())
            .from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.MEMBERSHIP_ID.eq(membershipId))
            .and(t.DELETED_AT.isNull)
            .orderBy(t.CREATED_AT.desc(), t.ID.desc())
            .fetch(::map)

    open fun listActiveByMembershipUnscoped(membershipId: Long): List<OutboundGrantRecord> =
        runWithoutTenantFilter {
            dsl.select(*t.fields())
                .from(t)
                .where(t.MEMBERSHIP_ID.eq(membershipId))
                .and(t.STATUS.eq("ACTIVE"))
                .and(t.DELETED_AT.isNull)
                .fetch(::map)
        }

    open fun pageByTenant(tenantId: Long, pageNum: Long, pageSize: Long): PageResult<OutboundGrantRecord> =
        dsl.pageSelect(
            t,
            t.TENANT_ID.eq(tenantId).and(t.DELETED_AT.isNull),
            listOf(t.CREATED_AT.desc(), t.ID.desc()),
            pageNum,
            pageSize,
            ::map,
            *t.fields()
        )

    open fun upsertGrant(entity: OutboundGrantRecord) {
        val now = LocalDateTime.now(ZoneOffset.UTC)
        val existing = findActiveOrAny(
            entity.tenantId!!,
            entity.providerId!!,
            entity.membershipId!!,
            entity.agentScopeId
        )
        if (existing != null) {
            entity.id = existing.id
            entity.uuid = existing.uuid
            dsl.update(t)
                .set(t.ACCESS_TOKEN_ENCRYPTED, entity.accessTokenEncrypted)
                .set(t.REFRESH_TOKEN_ENCRYPTED, entity.refreshTokenEncrypted)
                .set(t.TOKEN_TYPE, entity.tokenType)
                .set(t.GRANTED_SCOPES, entity.grantedScopes)
                .set(t.EXPIRES_AT, entity.expiresAt?.atZoneSameInstant(ZoneOffset.UTC)?.toLocalDateTime())
                .set(t.EXTERNAL_ACCOUNT_ID, entity.externalAccountId)
                .set(t.STATUS, entity.status)
                .set(t.LAST_REFRESHED_AT, entity.lastRefreshedAt?.atZoneSameInstant(ZoneOffset.UTC)?.toLocalDateTime())
                .set(t.UPDATED_AT, now)
                .where(t.TENANT_ID.eq(entity.tenantId).and(t.ID.eq(existing.id)))
                .execute()
        } else {
            dsl.insertInto(t)
                .set(t.ID, entity.id)
                .set(t.UUID, entity.uuid)
                .set(t.TENANT_ID, entity.tenantId)
                .set(t.PROVIDER_ID, entity.providerId)
                .set(t.MEMBERSHIP_ID, entity.membershipId)
                .set(t.AGENT_ID, entity.agentId)
                .set(t.AGENT_SCOPE_ID, entity.agentScopeId)
                .set(t.ACCESS_TOKEN_ENCRYPTED, entity.accessTokenEncrypted)
                .set(t.REFRESH_TOKEN_ENCRYPTED, entity.refreshTokenEncrypted)
                .set(t.TOKEN_TYPE, entity.tokenType)
                .set(t.GRANTED_SCOPES, entity.grantedScopes)
                .set(t.EXPIRES_AT, entity.expiresAt?.atZoneSameInstant(ZoneOffset.UTC)?.toLocalDateTime())
                .set(t.EXTERNAL_ACCOUNT_ID, entity.externalAccountId)
                .set(t.STATUS, entity.status)
                .set(t.LAST_REFRESHED_AT, entity.lastRefreshedAt?.atZoneSameInstant(ZoneOffset.UTC)?.toLocalDateTime())
                .set(t.CREATED_AT, now)
                .set(t.UPDATED_AT, now)
                .execute()
        }
    }

    open fun updateStatus(tenantId: Long, id: Long, status: String) {
        dsl.update(t)
            .set(t.STATUS, status)
            .set(t.UPDATED_AT, LocalDateTime.now(ZoneOffset.UTC))
            .where(t.TENANT_ID.eq(tenantId).and(t.ID.eq(id)))
            .execute()
    }

    open fun touchLastUsed(tenantId: Long, id: Long) {
        val now = LocalDateTime.now(ZoneOffset.UTC)
        dsl.update(t)
            .set(t.LAST_USED_AT, now)
            .set(t.UPDATED_AT, now)
            .where(t.TENANT_ID.eq(tenantId).and(t.ID.eq(id)))
            .execute()
    }

    open fun membershipUuidById(membershipId: Long): String? {
        val im = IdentityMemberships.IDENTITY_MEMBERSHIPS
        return dsl.select(im.UUID)
            .from(im)
            .where(im.ID.eq(membershipId).and(im.DELETED_AT.isNull))
            .limit(1)
            .fetchOne(im.UUID)
    }

    open fun map(record: Record): OutboundGrantRecord = OutboundGrantRecord(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        providerId = record.get(t.PROVIDER_ID),
        membershipId = record.get(t.MEMBERSHIP_ID),
        agentId = record.get(t.AGENT_ID),
        agentScopeId = record.get(t.AGENT_SCOPE_ID) ?: 0L,
        accessTokenEncrypted = record.get(t.ACCESS_TOKEN_ENCRYPTED),
        refreshTokenEncrypted = record.get(t.REFRESH_TOKEN_ENCRYPTED),
        tokenType = record.get(t.TOKEN_TYPE) ?: "Bearer",
        grantedScopes = record.get(t.GRANTED_SCOPES),
        expiresAt = record.get(t.EXPIRES_AT)?.atOffset(ZoneOffset.UTC),
        externalAccountId = record.get(t.EXTERNAL_ACCOUNT_ID),
        status = record.get(t.STATUS) ?: "ACTIVE",
        lastRefreshedAt = record.get(t.LAST_REFRESHED_AT)?.atOffset(ZoneOffset.UTC),
        lastUsedAt = record.get(t.LAST_USED_AT)?.atOffset(ZoneOffset.UTC),
        createdAt = record.get(t.CREATED_AT)?.atOffset(ZoneOffset.UTC),
        updatedAt = record.get(t.UPDATED_AT)?.atOffset(ZoneOffset.UTC)
    )
}
