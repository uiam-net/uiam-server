package net.uiam.authn.service.impl

import net.uiam.authn.domain.CustomUserDetails
import net.uiam.authn.service.IOAuth2UserDetailsService
import net.uiam.authz.service.IRoleService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.identity.IMembershipInternalService
import org.slf4j.LoggerFactory
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.userdetails.UserDetails
import org.springframework.security.core.userdetails.UsernameNotFoundException
import org.springframework.stereotype.Service

/**
 * 自定义用户详情服务实现
 *
 * 使用单层 Membership 模型加载用户
 *
 * @author UIAM Team
 */
@Service("oauth2UserDetailsService")
open class CustomUserDetailsServiceImpl(
    private val membershipRepository: MembershipRepository,
    private val roleService: IRoleService,
    // 014：username→email→phone 三段匹配（与 /v1/login 的 identifier 语义对齐）
    private val membershipInternalService: IMembershipInternalService? = null
) : IOAuth2UserDetailsService {

    private val logger = LoggerFactory.getLogger(CustomUserDetailsServiceImpl::class.java)

    companion object {
        private const val DEFAULT_TENANT_CODE = "default"
    }

    override fun loadUserByUsername(username: String): UserDetails {
        // 租户上下文存在（password grant provider 已按 tenant_code 解析并注入）→ 严格按租户过滤。
        // 无租户上下文时保留旧的主成员关系回退（供单租户/系统级用途），
        // 但绝不允许"提交了租户却查到别的租户的同名用户"——那是跨租户串号。
        val contextTenantId = net.uiam.core.context.RequestContext.getTenantId()
        val membership = if (contextTenantId != null) {
            // 014：identifier 三段匹配 username→email→phone（手机号即登录标识的场景），
            // 租户过滤不放宽——跨租户同名/同号仍不可见
            membershipInternalService?.getByIdentifierInTenant(contextTenantId, username)
                ?: membershipRepository.findMembershipByTenantAndUsername(contextTenantId, username)
        } else {
            membershipRepository.findMembershipByUsername(username)
        } ?: throw UsernameNotFoundException("User not found: $username")

        if (membership.status != 1) {
            throw UsernameNotFoundException("User is suspended: $username")
        }

        val resolvedTenantCode = net.uiam.core.context.RequestContext.getTenantCode()
            .takeIf { it.isNotBlank() }
            ?: DEFAULT_TENANT_CODE

        logger.debug(
            "Creating CustomUserDetails: membershipId={}, tenantId={}, spaceId={}",
            membership.id, membership.tenantId, membership.spaceId
        )

        val authorities = buildGrantedAuthorities(membership.id!!, membership.tenantId!!)

        return CustomUserDetails.builder(
            userId = membership.id!!.toString(),
            username = membership.username!!,
            password = "" // 密码由 CredentialService 验证
        )
            .tenantId(membership.tenantId?.toString())
            .tenantCode(resolvedTenantCode)
            .spaceId(membership.spaceId?.toString())
            // 014：身份自然键进 token claims 的数据源
            .phone(membership.phone)
            .email(membership.email)
            .authorities(authorities)
            .accountExpired(false)
            .accountLocked(membership.status != 1)
            .credentialsExpired(false)
            .disabled(membership.status != 1)
            .build()
    }

    private fun buildGrantedAuthorities(membershipId: Long, tenantId: Long): List<SimpleGrantedAuthority> {
        val authorities = mutableListOf<SimpleGrantedAuthority>()

        authorities.add(SimpleGrantedAuthority("SCOPE_openid"))
        authorities.add(SimpleGrantedAuthority("SCOPE_profile"))
        authorities.add(SimpleGrantedAuthority("SCOPE_email"))

        try {
            val roles = roleService.getRolesByUser(membershipId)
            if (roles.isNotEmpty()) {
                roles.forEach { role ->
                    role.code?.let { roleCode ->
                        authorities.add(SimpleGrantedAuthority("ROLE_$roleCode"))
                    }
                }
            } else {
                authorities.add(SimpleGrantedAuthority("ROLE_USER"))
            }
        } catch (e: Exception) {
            logger.error("加载用户角色失败: membershipId={}, error={}", membershipId, e.message, e)
            authorities.add(SimpleGrantedAuthority("ROLE_USER"))
        }

        return authorities
    }
}
