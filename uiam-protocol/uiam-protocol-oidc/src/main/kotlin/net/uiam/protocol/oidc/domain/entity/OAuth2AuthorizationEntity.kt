package net.uiam.protocol.oidc.domain.entity

import java.time.LocalDateTime

/**
 * OAuth2 授权记录实体
 *
 * 对应 Spring Authorization Server 的 OAuth2Authorization 持久化模型，
 * 使用业务表 authn_oauth2_authorizations 存储，并统一采用 BIGINT 主键。
 */
data class OAuth2AuthorizationEntity(
    var id: Long? = null,

    var uuid: String? = null,

    var registeredClientId: String? = null,

    var principalName: String? = null,

    var authorizationGrantType: String? = null,

    var authorizedScopes: String? = null,

    var attributes: String? = null,

    var state: String? = null,

    var authorizationCodeValue: String? = null,

    var authorizationCodeIssuedAt: LocalDateTime? = null,

    var authorizationCodeExpiresAt: LocalDateTime? = null,

    var authorizationCodeMetadata: String? = null,

    var accessTokenValue: String? = null,

    var accessTokenIssuedAt: LocalDateTime? = null,

    var accessTokenExpiresAt: LocalDateTime? = null,

    var accessTokenMetadata: String? = null,

    var accessTokenType: String? = null,

    var accessTokenScopes: String? = null,

    var oidcIdTokenValue: String? = null,

    var oidcIdTokenIssuedAt: LocalDateTime? = null,

    var oidcIdTokenExpiresAt: LocalDateTime? = null,

    var oidcIdTokenMetadata: String? = null,

    var refreshTokenValue: String? = null,

    var refreshTokenIssuedAt: LocalDateTime? = null,

    var refreshTokenExpiresAt: LocalDateTime? = null,

    var refreshTokenMetadata: String? = null,

    var userCodeValue: String? = null,

    var userCodeIssuedAt: LocalDateTime? = null,

    var userCodeExpiresAt: LocalDateTime? = null,

    var userCodeMetadata: String? = null,

    var deviceCodeValue: String? = null,

    var deviceCodeIssuedAt: LocalDateTime? = null,

    var deviceCodeExpiresAt: LocalDateTime? = null,

    var deviceCodeMetadata: String? = null
)
