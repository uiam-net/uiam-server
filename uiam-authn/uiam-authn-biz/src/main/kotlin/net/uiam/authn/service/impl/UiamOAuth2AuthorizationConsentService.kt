package net.uiam.authn.service.impl

import org.jooq.DSLContext
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.stereotype.Service
import net.uiam.db.tables.AuthnOauth2AuthorizationConsents

/**
 * UIAM jOOQ OAuth2 授权同意服务实现。
 *
 * 从 `authn_oauth2_authorization_consents` 表管理授权同意记录（单表 CRUD）。
 * 已从 JdbcTemplate 迁移至 jOOQ DSL；行为不变。
 *
 * @author UIAM Team
 */
@Service
open class UiamOAuth2AuthorizationConsentService(
    private val dsl: DSLContext,
    private val registeredClientRepository: RegisteredClientRepository
) : OAuth2AuthorizationConsentService {

    companion object {
        // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
        private val t = AuthnOauth2AuthorizationConsents.AUTHN_OAUTH2_AUTHORIZATION_CONSENTS
        private val table = t
    }

    override fun save(authorizationConsent: OAuth2AuthorizationConsent) {
        val existingConsent = findById(
            authorizationConsent.registeredClientId,
            authorizationConsent.principalName
        )
        val authorities = serializeAuthorities(authorizationConsent.authorities)

        if (existingConsent == null) {
            dsl.insertInto(table)
                .set(t.REGISTERED_CLIENT_ID, authorizationConsent.registeredClientId)
                .set(t.PRINCIPAL_NAME, authorizationConsent.principalName)
                .set(t.AUTHORITIES, authorities)
                // created_at/updated_at 列 NOT NULL 且无库端默认值——缺省插入在 PG 直接违反约束
                // （2026-09-18 RFC 8707 实况验证发现：consent 批准 500，公共客户端授权码流程被堵死）
                .set(t.CREATED_AT, java.time.LocalDateTime.now())
                .set(t.UPDATED_AT, java.time.LocalDateTime.now())
                .execute()
        } else {
            dsl.update(table)
                .set(t.AUTHORITIES, authorities)
                .set(t.UPDATED_AT, java.time.LocalDateTime.now())
                .where(t.REGISTERED_CLIENT_ID.eq(authorizationConsent.registeredClientId))
                .and(t.PRINCIPAL_NAME.eq(authorizationConsent.principalName))
                .execute()
        }
    }

    override fun remove(authorizationConsent: OAuth2AuthorizationConsent) {
        dsl.deleteFrom(table)
            .where(t.REGISTERED_CLIENT_ID.eq(authorizationConsent.registeredClientId))
            .and(t.PRINCIPAL_NAME.eq(authorizationConsent.principalName))
            .execute()
    }

    override fun findById(registeredClientId: String, principalName: String): OAuth2AuthorizationConsent? {
        return dsl.select(t.REGISTERED_CLIENT_ID, t.PRINCIPAL_NAME, t.AUTHORITIES)
            .from(table)
            .where(t.REGISTERED_CLIENT_ID.eq(registeredClientId))
            .and(t.PRINCIPAL_NAME.eq(principalName))
            .fetchOne(::mapConsent)
    }

    private fun mapConsent(record: org.jooq.Record): OAuth2AuthorizationConsent {
        val clientId = record[t.REGISTERED_CLIENT_ID]
        val registeredClient = registeredClientRepository.findById(clientId)
            ?: throw IllegalStateException("Registered client not found: $clientId")

        val principalName = record[t.PRINCIPAL_NAME]
        val authoritiesString = record[t.AUTHORITIES]

        val builder = OAuth2AuthorizationConsent.withId(clientId, principalName)
        if (!authoritiesString.isNullOrBlank()) {
            deserializeAuthorities(authoritiesString).forEach { authority ->
                builder.authority(authority)
            }
        }
        return builder.build()
    }

    private fun serializeAuthorities(authorities: Set<GrantedAuthority>): String =
        authorities.joinToString(",") { it.authority ?: "" }

    private fun deserializeAuthorities(authoritiesString: String): Set<GrantedAuthority> {
        if (authoritiesString.isBlank()) {
            return emptySet()
        }
        return authoritiesString.split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .map { SimpleGrantedAuthority(it) }
            .toSet()
    }
}
