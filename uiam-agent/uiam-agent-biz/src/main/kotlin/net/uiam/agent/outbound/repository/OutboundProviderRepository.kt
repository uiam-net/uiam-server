package net.uiam.agent.outbound.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AgentOutboundProviders
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

data class OutboundProviderRecord(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var code: String? = null,
    var displayName: String? = null,
    var description: String? = null,
    var providerType: String? = null,
    var grantIsolationMode: String = "USER_SHARED",
    var authorizationUrl: String? = null,
    var tokenUrl: String? = null,
    var revocationUrl: String? = null,
    var clientId: String? = null,
    var clientSecretEncrypted: String? = null,
    var defaultScopes: String? = null,
    var allowedRedirectUris: String? = null,
    var targetAudience: String? = null,
    var pkceEnabled: Boolean = true,
    var extraParams: String? = null,
    var status: Int = 1,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null
)

@Repository
open class OutboundProviderRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = AgentOutboundProviders.AGENT_OUTBOUND_PROVIDERS

    open fun nextId(): Long = snowflakeIdGenerator.nextId()

    open fun findByUuid(uuid: String): OutboundProviderRecord? =
        dsl.select(*t.fields())
            .from(t)
            .where(t.UUID.eq(uuid).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::map)

    open fun findById(id: Long): OutboundProviderRecord? =
        dsl.select(*t.fields())
            .from(t)
            .where(t.ID.eq(id).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::map)

    open fun findByCode(tenantId: Long, code: String): OutboundProviderRecord? =
        dsl.select(*t.fields())
            .from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.CODE.eq(code))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)

    open fun listActiveByTenant(tenantId: Long): List<OutboundProviderRecord> =
        dsl.select(*t.fields())
            .from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.STATUS.eq(1))
            .and(t.DELETED_AT.isNull)
            .orderBy(t.CREATED_AT.desc(), t.ID.desc())
            .fetch(::map)

    open fun pageByTenant(tenantId: Long, pageNum: Long, pageSize: Long): PageResult<OutboundProviderRecord> =
        dsl.pageSelect(
            t,
            t.TENANT_ID.eq(tenantId).and(t.DELETED_AT.isNull),
            listOf(t.CREATED_AT.desc(), t.ID.desc()),
            pageNum,
            pageSize,
            ::map,
            *t.fields()
        )

    open fun insert(entity: OutboundProviderRecord) {
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.CODE, entity.code)
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.DESCRIPTION, entity.description)
            .set(t.PROVIDER_TYPE, entity.providerType)
            .set(t.GRANT_ISOLATION_MODE, entity.grantIsolationMode)
            .set(t.AUTHORIZATION_URL, entity.authorizationUrl)
            .set(t.TOKEN_URL, entity.tokenUrl)
            .set(t.REVOCATION_URL, entity.revocationUrl)
            .set(t.CLIENT_ID, entity.clientId)
            .set(t.CLIENT_SECRET_ENCRYPTED, entity.clientSecretEncrypted)
            .set(t.DEFAULT_SCOPES, entity.defaultScopes)
            .set(t.ALLOWED_REDIRECT_URIS, entity.allowedRedirectUris)
            .set(t.TARGET_AUDIENCE, entity.targetAudience)
            .set(t.PKCE_ENABLED, if (entity.pkceEnabled) 1.toShort() else 0.toShort())
            .set(t.EXTRA_PARAMS, entity.extraParams)
            .set(t.STATUS, entity.status.toShort())
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, now)
            .set(t.UPDATED_AT, now)
            .execute()
    }

    open fun update(entity: OutboundProviderRecord) {
        dsl.update(t)
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.DESCRIPTION, entity.description)
            .set(t.GRANT_ISOLATION_MODE, entity.grantIsolationMode)
            .set(t.AUTHORIZATION_URL, entity.authorizationUrl)
            .set(t.TOKEN_URL, entity.tokenUrl)
            .set(t.REVOCATION_URL, entity.revocationUrl)
            .set(t.CLIENT_ID, entity.clientId)
            .set(t.CLIENT_SECRET_ENCRYPTED, entity.clientSecretEncrypted)
            .set(t.DEFAULT_SCOPES, entity.defaultScopes)
            .set(t.ALLOWED_REDIRECT_URIS, entity.allowedRedirectUris)
            .set(t.TARGET_AUDIENCE, entity.targetAudience)
            .set(t.PKCE_ENABLED, if (entity.pkceEnabled) 1.toShort() else 0.toShort())
            .set(t.EXTRA_PARAMS, entity.extraParams)
            .set(t.STATUS, entity.status.toShort())
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.UPDATED_AT, LocalDateTime.now())
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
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

    open fun map(record: Record): OutboundProviderRecord = OutboundProviderRecord(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        code = record.get(t.CODE),
        displayName = record.get(t.DISPLAY_NAME),
        description = record.get(t.DESCRIPTION),
        providerType = record.get(t.PROVIDER_TYPE),
        grantIsolationMode = record.get(t.GRANT_ISOLATION_MODE) ?: "USER_SHARED",
        authorizationUrl = record.get(t.AUTHORIZATION_URL),
        tokenUrl = record.get(t.TOKEN_URL),
        revocationUrl = record.get(t.REVOCATION_URL),
        clientId = record.get(t.CLIENT_ID),
        clientSecretEncrypted = record.get(t.CLIENT_SECRET_ENCRYPTED),
        defaultScopes = record.get(t.DEFAULT_SCOPES),
        allowedRedirectUris = record.get(t.ALLOWED_REDIRECT_URIS),
        targetAudience = record.get(t.TARGET_AUDIENCE),
        pkceEnabled = (record.get(t.PKCE_ENABLED) ?: 1.toShort()) == 1.toShort(),
        extraParams = record.get(t.EXTRA_PARAMS),
        status = (record.get(t.STATUS) ?: 1.toShort()).toInt(),
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        createdAt = record.get(t.CREATED_AT)?.atOffset(ZoneOffset.UTC),
        updatedAt = record.get(t.UPDATED_AT)?.atOffset(ZoneOffset.UTC)
    )
}
