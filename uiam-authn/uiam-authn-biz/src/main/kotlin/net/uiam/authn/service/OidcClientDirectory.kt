package net.uiam.authn.service

import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Component
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.db.tables.AuthnApplications

/**
 * OIDC / 登录客户端只读目录（jOOQ 直查，与 UiamRegisteredClientRepository 同款基线：
 * 未软删 + status > 0）。
 *
 * 列投影最小化：仅取登录上下文所需非敏感列，不含 CLIENT_SECRET_ENCRYPTED / JWK_SET 等密钥材料。
 * 独立成 open bean 以便控制器与 FlowEngine 单元测试 mock 掉 DB 访问层。
 */
@Component
open class OidcClientDirectory(private val dsl: DSLContext) {

    private val t = AuthnApplications.AUTHN_APPLICATIONS

    open fun findByClientId(clientId: String): OidcClientApplicationRow? = runWithoutTenantFilter {
        dsl.select(t.UUID, t.NAME, t.CLIENT_ID, t.TENANT_ID, t.DEFAULT_SPACE_CODE, t.IS_CROSS_TENANT, t.TYPE)
            .from(t)
            .where(t.CLIENT_ID.eq(clientId))
            .and(t.DELETED_AT.isNull)
            .and(t.STATUS.gt(0.toShort()))
            .limit(1)
            .fetchOne(::mapRow)
    }

    open fun findByUuid(uuid: String): OidcClientApplicationRow? = runWithoutTenantFilter {
        dsl.select(t.UUID, t.NAME, t.CLIENT_ID, t.TENANT_ID, t.DEFAULT_SPACE_CODE, t.IS_CROSS_TENANT, t.TYPE)
            .from(t)
            .where(t.UUID.eq(uuid))
            .and(t.DELETED_AT.isNull)
            .and(t.STATUS.gt(0.toShort()))
            .limit(1)
            .fetchOne(::mapRow)
    }

    private fun mapRow(record: Record): OidcClientApplicationRow = OidcClientApplicationRow(
        uuid = record[t.UUID],
        name = record[t.NAME],
        clientId = record[t.CLIENT_ID],
        tenantId = record[t.TENANT_ID],
        defaultSpaceCode = record[t.DEFAULT_SPACE_CODE],
        isCrossTenant = record[t.IS_CROSS_TENANT] ?: false,
        type = record[t.TYPE],
    )
}

/** OIDC / 登录客户端只读行投影（内部流转，不出 HTTP 契约） */
data class OidcClientApplicationRow(
    val uuid: String? = null,
    val name: String? = null,
    val clientId: String? = null,
    val tenantId: Long? = null,
    val defaultSpaceCode: String? = null,
    val isCrossTenant: Boolean = false,
    val type: String? = null,
)
