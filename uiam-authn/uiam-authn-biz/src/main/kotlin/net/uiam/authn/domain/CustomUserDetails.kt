package net.uiam.authn.domain

import org.springframework.security.core.GrantedAuthority

/**
 * 自定义用户详情
 *
 * 扩展 Spring Security UserDetails，添加 UIAM 特定字段：
 * - userId: 用户ID（用于 JWT claims 和业务逻辑）
 * - tenantId: 租户ID
 * - tenantCode: 租户代码
 * - spaceId: 空间ID
 *
 * @author UIAM Team
 */
data class CustomUserDetails(
    override val userId: String,
    override val tenantId: String?,
    override val tenantCode: String,
    override val spaceId: String?,
    private val username: String,
    private val password: String,
    private val authorities: Collection<GrantedAuthority>,
    private val accountExpired: Boolean = false,
    private val accountLocked: Boolean = false,
    private val credentialsExpired: Boolean = false,
    private val disabled: Boolean = false,
    override val phone: String? = null,
    override val email: String? = null
) : UiamUserDetails {

    override fun getUsername(): String = username

    override fun getPassword(): String = password

    override fun getAuthorities(): Collection<GrantedAuthority> = authorities

    override fun isAccountNonExpired(): Boolean = !accountExpired

    override fun isAccountNonLocked(): Boolean = !accountLocked

    override fun isCredentialsNonExpired(): Boolean = !credentialsExpired

    override fun isEnabled(): Boolean = !disabled

    /**
     * 获取用户ID（用于 JwtTokenCustomizer）
     */
    fun getId(): String = userId

    // 注意：Kotlin 的 val tenantId 会自动生成 getTenantId() 方法，无需显式定义

    /**
     * Builder for CustomUserDetails
     */
    companion object {
        fun builder(
            userId: String,
            username: String,
            password: String
        ): Builder {
            return Builder(userId, username, password)
        }

        class Builder(
            private val userId: String,
            private val username: String,
            private val password: String
        ) {
            private var tenantId: String? = null
            private var tenantCode: String = ""
            private var spaceId: String? = null
            private val authorities: MutableCollection<GrantedAuthority> = mutableListOf()
            private var accountExpired: Boolean = false
            private var accountLocked: Boolean = false
            private var credentialsExpired: Boolean = false
            private var disabled: Boolean = false
            private var phone: String? = null
            private var email: String? = null

            fun tenantId(tenantId: String?) = apply { this.tenantId = tenantId }
            fun tenantCode(tenantCode: String) = apply { this.tenantCode = tenantCode }
            fun spaceId(spaceId: String?) = apply { this.spaceId = spaceId }
            fun authorities(authorities: Collection<GrantedAuthority>) = apply {
                this.authorities.clear()
                this.authorities.addAll(authorities)
            }

            fun authority(authority: GrantedAuthority) = apply { this.authorities.add(authority) }
            fun accountExpired(accountExpired: Boolean) = apply { this.accountExpired = accountExpired }
            fun accountLocked(accountLocked: Boolean) = apply { this.accountLocked = accountLocked }
            fun credentialsExpired(credentialsExpired: Boolean) = apply { this.credentialsExpired = credentialsExpired }
            fun disabled(disabled: Boolean) = apply { this.disabled = disabled }
            fun phone(phone: String?) = apply { this.phone = phone }
            fun email(email: String?) = apply { this.email = email }

            fun build(): CustomUserDetails {
                return CustomUserDetails(
                    userId = userId,
                    tenantId = tenantId,
                    tenantCode = tenantCode,
                    spaceId = spaceId,
                    username = username,
                    password = password,
                    authorities = authorities.toList(),
                    accountExpired = accountExpired,
                    accountLocked = accountLocked,
                    credentialsExpired = credentialsExpired,
                    disabled = disabled,
                    phone = phone,
                    email = email
                )
            }
        }
    }
}
