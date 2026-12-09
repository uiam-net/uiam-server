package net.uiam.authn.domain

import com.fasterxml.jackson.annotation.JsonIgnoreProperties
import org.springframework.security.core.GrantedAuthority

/**
 * OIDC 授权码/会话主体（Decision 2A）：
 * - `userId`：内部成员关系雪花 ID 字符串（供 JwtTokenCustomizer 写入 `user_id`/`membership_id`）；
 * - `membershipUuid`：成员关系 UUIDv7（用于 `OAuth2Authorization.principalName` 与 `OAuth2AuthorizationConsent.principalName`）；
 * - `username`：`getUsername()` 返回值，驱动 OIDC `id_token` / `/oidc/userinfo` 的 `sub` claim。
 */
@JsonIgnoreProperties(ignoreUnknown = true)
data class OidcUserPrincipal(
    override val userId: String,
    val membershipUuid: String,
    override val tenantId: String?,
    override val tenantCode: String,
    override val spaceId: String?,
    private val username: String,
    private val authorities: Collection<GrantedAuthority> = emptyList(),
    override val phone: String? = null,
    override val email: String? = null,
) : UiamUserDetails {
    override fun getUsername(): String = username
    override fun getPassword(): String? = null
    override fun getAuthorities(): Collection<GrantedAuthority> = authorities
    override fun isAccountNonExpired(): Boolean = true
    override fun isAccountNonLocked(): Boolean = true
    override fun isCredentialsNonExpired(): Boolean = true
    override fun isEnabled(): Boolean = true
}
