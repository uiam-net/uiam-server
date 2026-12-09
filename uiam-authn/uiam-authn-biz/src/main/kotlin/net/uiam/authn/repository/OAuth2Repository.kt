package net.uiam.authn.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.authn.domain.entity.TokenExchangeLogEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.AuthnOauth2Authorizations
import net.uiam.db.tables.AuthnTokenExchangeLogs
import net.uiam.protocol.oidc.domain.entity.OAuth2AuthorizationEntity
import java.time.LocalDateTime

@Repository
open class OAuth2Repository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // ================================ authn_oauth2_authorizations ================================

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val a = AuthnOauth2Authorizations.AUTHN_OAUTH2_AUTHORIZATIONS
    private val authzTable = a
    private val authzAllFields = a.fields()

    // ================================ authn_token_exchange_logs ================================

    private val l = AuthnTokenExchangeLogs.AUTHN_TOKEN_EXCHANGE_LOGS
    private val logTable = l

    // ================================ OAuth2 Authorization CRUD ================================

    open fun findAuthzById(id: Long): OAuth2AuthorizationEntity? {
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(a.ID.eq(id))
            .limit(1)
            .fetchOne(::mapAuthz)
    }

    open fun findAuthzByUuid(uuid: String): OAuth2AuthorizationEntity? {
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(a.UUID.eq(uuid))
            .limit(1)
            .fetchOne(::mapAuthz)
    }

    open fun findAuthzByState(state: String): OAuth2AuthorizationEntity? {
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(a.STATE.eq(state))
            .limit(1)
            .fetchOne(::mapAuthz)
    }

    open fun findAuthzByAuthorizationCodeValue(tokenValue: String): OAuth2AuthorizationEntity? {
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(a.AUTHORIZATION_CODE_VALUE.eq(tokenValue))
            .limit(1)
            .fetchOne(::mapAuthz)
    }

    open fun findAuthzByAccessTokenValue(tokenValue: String): OAuth2AuthorizationEntity? {
        // 083：哈希等值查（索引命中）；回填缺失的存量行回退明文比对保证不漏
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(
                a.ACCESS_TOKEN_HASH.eq(sha256Hex(tokenValue))
                    .or(a.ACCESS_TOKEN_HASH.isNull.and(a.ACCESS_TOKEN_VALUE.eq(tokenValue)))
            )
            .limit(1)
            .fetchOne(::mapAuthz)
    }

    open fun findAuthzByOidcIdTokenValue(tokenValue: String): OAuth2AuthorizationEntity? {
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(a.OIDC_ID_TOKEN_VALUE.eq(tokenValue))
            .limit(1)
            .fetchOne(::mapAuthz)
    }

    open fun findAuthzByRefreshTokenValue(tokenValue: String): OAuth2AuthorizationEntity? {
        // 083：同 access token——哈希索引查 + 存量回退
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(
                a.REFRESH_TOKEN_HASH.eq(sha256Hex(tokenValue))
                    .or(a.REFRESH_TOKEN_HASH.isNull.and(a.REFRESH_TOKEN_VALUE.eq(tokenValue)))
            )
            .limit(1)
            .fetchOne(::mapAuthz)
    }

    open fun findAuthzByUserCodeValue(tokenValue: String): OAuth2AuthorizationEntity? {
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(a.USER_CODE_VALUE.eq(tokenValue))
            .limit(1)
            .fetchOne(::mapAuthz)
    }

    open fun findAuthzByDeviceCodeValue(tokenValue: String): OAuth2AuthorizationEntity? {
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(a.DEVICE_CODE_VALUE.eq(tokenValue))
            .limit(1)
            .fetchOne(::mapAuthz)
    }

    open fun listAuthzByClientId(registeredClientId: String): List<OAuth2AuthorizationEntity> {
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(a.REGISTERED_CLIENT_ID.eq(registeredClientId))
            .fetch(::mapAuthz)
    }

    /**
     * 列出某主体（principal_name，password grant = 登录名）的全部授权记录。
     * 成员禁用/删除时按主体撤销 token 使用（018）。
     */
    open fun listAuthzByPrincipalName(principalName: String): List<OAuth2AuthorizationEntity> {
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(a.PRINCIPAL_NAME.eq(principalName))
            .fetch(::mapAuthz)
    }

    /**
     * 列出指定客户端的所有含 access_token 的授权记录
     */
    open fun listAuthzByClientIdWithAccessToken(registeredClientId: String): List<OAuth2AuthorizationEntity> {
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(a.REGISTERED_CLIENT_ID.eq(registeredClientId))
            .and(a.ACCESS_TOKEN_VALUE.isNotNull)
            .fetch(::mapAuthz)
    }

    /**
     * 列出指定客户端的有效（未过期）access-token 授权记录
     */
    open fun listAuthzByClientIdActiveAccessToken(registeredClientId: String, now: LocalDateTime): List<OAuth2AuthorizationEntity> {
        return dsl.select(*authzAllFields)
            .from(authzTable)
            .where(a.REGISTERED_CLIENT_ID.eq(registeredClientId))
            .and(a.ACCESS_TOKEN_VALUE.isNotNull)
            .and(a.ACCESS_TOKEN_EXPIRES_AT.gt(now))
            .orderBy(a.ACCESS_TOKEN_ISSUED_AT.desc())
            .fetch(::mapAuthz)
    }

    open fun insertAuthz(entity: OAuth2AuthorizationEntity): Int {
        prepareAuthzForInsert(entity)
        return dsl.insertInto(authzTable)
            .set(a.ID, entity.id)
            .set(a.UUID, entity.uuid)
            .set(a.REGISTERED_CLIENT_ID, entity.registeredClientId)
            .set(a.PRINCIPAL_NAME, entity.principalName)
            .set(a.AUTHORIZATION_GRANT_TYPE, entity.authorizationGrantType)
            .set(a.AUTHORIZED_SCOPES, entity.authorizedScopes)
            .set(a.ATTRIBUTES, entity.attributes)
            .set(a.STATE, entity.state)
            .set(a.AUTHORIZATION_CODE_VALUE, entity.authorizationCodeValue)
            .set(a.AUTHORIZATION_CODE_ISSUED_AT, entity.authorizationCodeIssuedAt)
            .set(a.AUTHORIZATION_CODE_EXPIRES_AT, entity.authorizationCodeExpiresAt)
            .set(a.AUTHORIZATION_CODE_METADATA, entity.authorizationCodeMetadata)
            .set(a.ACCESS_TOKEN_VALUE, entity.accessTokenValue)
            .set(a.ACCESS_TOKEN_HASH, entity.accessTokenValue?.let { sha256Hex(it) })
            .set(a.ACCESS_TOKEN_ISSUED_AT, entity.accessTokenIssuedAt)
            .set(a.ACCESS_TOKEN_EXPIRES_AT, entity.accessTokenExpiresAt)
            .set(a.ACCESS_TOKEN_METADATA, entity.accessTokenMetadata)
            .set(a.ACCESS_TOKEN_TYPE, entity.accessTokenType)
            .set(a.ACCESS_TOKEN_SCOPES, entity.accessTokenScopes)
            .set(a.OIDC_ID_TOKEN_VALUE, entity.oidcIdTokenValue)
            .set(a.OIDC_ID_TOKEN_ISSUED_AT, entity.oidcIdTokenIssuedAt)
            .set(a.OIDC_ID_TOKEN_EXPIRES_AT, entity.oidcIdTokenExpiresAt)
            .set(a.OIDC_ID_TOKEN_METADATA, entity.oidcIdTokenMetadata)
            .set(a.REFRESH_TOKEN_VALUE, entity.refreshTokenValue)
            .set(a.REFRESH_TOKEN_HASH, entity.refreshTokenValue?.let { sha256Hex(it) })
            .set(a.REFRESH_TOKEN_ISSUED_AT, entity.refreshTokenIssuedAt)
            .set(a.REFRESH_TOKEN_EXPIRES_AT, entity.refreshTokenExpiresAt)
            .set(a.REFRESH_TOKEN_METADATA, entity.refreshTokenMetadata)
            .set(a.USER_CODE_VALUE, entity.userCodeValue)
            .set(a.USER_CODE_ISSUED_AT, entity.userCodeIssuedAt)
            .set(a.USER_CODE_EXPIRES_AT, entity.userCodeExpiresAt)
            .set(a.USER_CODE_METADATA, entity.userCodeMetadata)
            .set(a.DEVICE_CODE_VALUE, entity.deviceCodeValue)
            .set(a.DEVICE_CODE_ISSUED_AT, entity.deviceCodeIssuedAt)
            .set(a.DEVICE_CODE_EXPIRES_AT, entity.deviceCodeExpiresAt)
            .set(a.DEVICE_CODE_METADATA, entity.deviceCodeMetadata)
            .execute()
    }

    open fun updateAuthz(entity: OAuth2AuthorizationEntity): Int {
        return dsl.update(authzTable)
            .set(a.REGISTERED_CLIENT_ID, entity.registeredClientId)
            .set(a.PRINCIPAL_NAME, entity.principalName)
            .set(a.AUTHORIZATION_GRANT_TYPE, entity.authorizationGrantType)
            .set(a.AUTHORIZED_SCOPES, entity.authorizedScopes)
            .set(a.ATTRIBUTES, entity.attributes)
            .set(a.STATE, entity.state)
            .set(a.AUTHORIZATION_CODE_VALUE, entity.authorizationCodeValue)
            .set(a.AUTHORIZATION_CODE_ISSUED_AT, entity.authorizationCodeIssuedAt)
            .set(a.AUTHORIZATION_CODE_EXPIRES_AT, entity.authorizationCodeExpiresAt)
            .set(a.AUTHORIZATION_CODE_METADATA, entity.authorizationCodeMetadata)
            .set(a.ACCESS_TOKEN_VALUE, entity.accessTokenValue)
            .set(a.ACCESS_TOKEN_HASH, entity.accessTokenValue?.let { sha256Hex(it) })
            .set(a.ACCESS_TOKEN_ISSUED_AT, entity.accessTokenIssuedAt)
            .set(a.ACCESS_TOKEN_EXPIRES_AT, entity.accessTokenExpiresAt)
            .set(a.ACCESS_TOKEN_METADATA, entity.accessTokenMetadata)
            .set(a.ACCESS_TOKEN_TYPE, entity.accessTokenType)
            .set(a.ACCESS_TOKEN_SCOPES, entity.accessTokenScopes)
            .set(a.OIDC_ID_TOKEN_VALUE, entity.oidcIdTokenValue)
            .set(a.OIDC_ID_TOKEN_ISSUED_AT, entity.oidcIdTokenIssuedAt)
            .set(a.OIDC_ID_TOKEN_EXPIRES_AT, entity.oidcIdTokenExpiresAt)
            .set(a.OIDC_ID_TOKEN_METADATA, entity.oidcIdTokenMetadata)
            .set(a.REFRESH_TOKEN_VALUE, entity.refreshTokenValue)
            .set(a.REFRESH_TOKEN_HASH, entity.refreshTokenValue?.let { sha256Hex(it) })
            .set(a.REFRESH_TOKEN_ISSUED_AT, entity.refreshTokenIssuedAt)
            .set(a.REFRESH_TOKEN_EXPIRES_AT, entity.refreshTokenExpiresAt)
            .set(a.REFRESH_TOKEN_METADATA, entity.refreshTokenMetadata)
            .set(a.USER_CODE_VALUE, entity.userCodeValue)
            .set(a.USER_CODE_ISSUED_AT, entity.userCodeIssuedAt)
            .set(a.USER_CODE_EXPIRES_AT, entity.userCodeExpiresAt)
            .set(a.USER_CODE_METADATA, entity.userCodeMetadata)
            .set(a.DEVICE_CODE_VALUE, entity.deviceCodeValue)
            .set(a.DEVICE_CODE_ISSUED_AT, entity.deviceCodeIssuedAt)
            .set(a.DEVICE_CODE_EXPIRES_AT, entity.deviceCodeExpiresAt)
            .set(a.DEVICE_CODE_METADATA, entity.deviceCodeMetadata)
            .where(a.ID.eq(entity.id))
            .execute()
    }

    open fun deleteAuthzById(id: Long): Int {
        return dsl.deleteFrom(authzTable)
            .where(a.ID.eq(id))
            .execute()
    }

    // ================================ Token Exchange Log CRUD ================================

    open fun insertTokenExchangeLog(entity: TokenExchangeLogEntity): Int {
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        return dsl.insertInto(logTable)
            .set(l.ID, entity.id)
            .set(l.UUID, entity.uuid)
            .set(l.TENANT_ID, entity.tenantId)
            .set(l.CLIENT_ID, entity.clientId)
            .set(l.ORIGINAL_TOKEN_ID, entity.originalTokenId)
            .set(l.ORIGINAL_SUBJECT, entity.originalSubject)
            .set(l.ORIGINAL_ACTOR, entity.originalActor)
            .set(l.EXCHANGED_TOKEN_ID, entity.exchangedTokenId)
            .set(l.EXCHANGED_SUBJECT, entity.exchangedSubject)
            .set(l.EXCHANGED_ACTOR, entity.exchangedActor)
            .set(l.REQUESTED_TOKEN_TYPE, entity.requestedTokenType)
            .set(l.REQUESTED_SCOPE, entity.requestedScope)
            .set(l.GRANTED_SCOPE, entity.grantedScope)
            .set(l.EXCHANGE_TYPE, entity.exchangeType)
            .set(l.IP_ADDRESS, entity.ipAddress)
            .set(l.USER_AGENT, entity.userAgent)
            .set(l.STATUS, entity.status)
            .set(l.ERROR_CODE, entity.errorCode)
            .set(l.ERROR_DESCRIPTION, entity.errorDescription)
            .set(l.CREATED_AT, entity.createdAt)
            .execute()
    }

    // ================================ Private Helpers ================================

    /** SHA-256 hex（小写，64 字符）——与 migration 012 的 MySQL SHA2/PG sha256 回填口径一致 */
    private fun sha256Hex(value: String): String =
        java.security.MessageDigest.getInstance("SHA-256")
            .digest(value.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private fun prepareAuthzForInsert(entity: OAuth2AuthorizationEntity) {
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
    }

    private fun mapAuthz(record: Record): OAuth2AuthorizationEntity {
        return OAuth2AuthorizationEntity(
            id = record.get(a.ID),
            uuid = record.get(a.UUID),
            registeredClientId = record.get(a.REGISTERED_CLIENT_ID),
            principalName = record.get(a.PRINCIPAL_NAME),
            authorizationGrantType = record.get(a.AUTHORIZATION_GRANT_TYPE),
            authorizedScopes = record.get(a.AUTHORIZED_SCOPES),
            attributes = record.get(a.ATTRIBUTES),
            state = record.get(a.STATE),
            authorizationCodeValue = record.get(a.AUTHORIZATION_CODE_VALUE),
            authorizationCodeIssuedAt = record.get(a.AUTHORIZATION_CODE_ISSUED_AT),
            authorizationCodeExpiresAt = record.get(a.AUTHORIZATION_CODE_EXPIRES_AT),
            authorizationCodeMetadata = record.get(a.AUTHORIZATION_CODE_METADATA),
            accessTokenValue = record.get(a.ACCESS_TOKEN_VALUE),
            accessTokenIssuedAt = record.get(a.ACCESS_TOKEN_ISSUED_AT),
            accessTokenExpiresAt = record.get(a.ACCESS_TOKEN_EXPIRES_AT),
            accessTokenMetadata = record.get(a.ACCESS_TOKEN_METADATA),
            accessTokenType = record.get(a.ACCESS_TOKEN_TYPE),
            accessTokenScopes = record.get(a.ACCESS_TOKEN_SCOPES),
            oidcIdTokenValue = record.get(a.OIDC_ID_TOKEN_VALUE),
            oidcIdTokenIssuedAt = record.get(a.OIDC_ID_TOKEN_ISSUED_AT),
            oidcIdTokenExpiresAt = record.get(a.OIDC_ID_TOKEN_EXPIRES_AT),
            oidcIdTokenMetadata = record.get(a.OIDC_ID_TOKEN_METADATA),
            refreshTokenValue = record.get(a.REFRESH_TOKEN_VALUE),
            refreshTokenIssuedAt = record.get(a.REFRESH_TOKEN_ISSUED_AT),
            refreshTokenExpiresAt = record.get(a.REFRESH_TOKEN_EXPIRES_AT),
            refreshTokenMetadata = record.get(a.REFRESH_TOKEN_METADATA),
            userCodeValue = record.get(a.USER_CODE_VALUE),
            userCodeIssuedAt = record.get(a.USER_CODE_ISSUED_AT),
            userCodeExpiresAt = record.get(a.USER_CODE_EXPIRES_AT),
            userCodeMetadata = record.get(a.USER_CODE_METADATA),
            deviceCodeValue = record.get(a.DEVICE_CODE_VALUE),
            deviceCodeIssuedAt = record.get(a.DEVICE_CODE_ISSUED_AT),
            deviceCodeExpiresAt = record.get(a.DEVICE_CODE_EXPIRES_AT),
            deviceCodeMetadata = record.get(a.DEVICE_CODE_METADATA)
        )
    }
}
