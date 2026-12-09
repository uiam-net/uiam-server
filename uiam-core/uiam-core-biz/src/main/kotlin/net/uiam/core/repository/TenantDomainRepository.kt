package net.uiam.core.repository

import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.domain.entity.TenantDomainEntity
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.db.tables.TenantDomains

@Repository
open class TenantDomainRepository(
    private val dsl: DSLContext
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = TenantDomains.TENANT_DOMAINS
    private val table = t
    private val allFields = t.fields()

    // region Public methods

    open fun findTenantDomain(domain: String): TenantDomainEntity? {
        // 跨租户：租户解析引导阶段租户尚未确定，需按域名跨租户查询
        return runWithoutTenantFilter {
            dsl.select(*allFields)
                .from(table)
                .where(t.DOMAIN.eq(domain))
                .and(t.VERIFIED.eq(true))
                .and(t.DELETED_AT.isNull)
                .limit(1)
                .fetchOne(::mapTenantDomain)
        }
    }

    // endregion

    // region Private helpers

    private fun mapTenantDomain(record: Record): TenantDomainEntity {
        return TenantDomainEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            domain = record.get(t.DOMAIN),
            verified = if (record.get(t.VERIFIED) == true) 1 else 0,
            sslEnabled = if (record.get(t.SSL_ENABLED) == true) 1 else 0,
            sslCert = record.get(t.SSL_CERT),
            sslKey = record.get(t.SSL_KEY),
            createdAt = record.get(t.CREATED_AT),
            updatedAt = record.get(t.UPDATED_AT),
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
            deletedAt = record.get(t.DELETED_AT)
        )
    }

    // endregion
}
