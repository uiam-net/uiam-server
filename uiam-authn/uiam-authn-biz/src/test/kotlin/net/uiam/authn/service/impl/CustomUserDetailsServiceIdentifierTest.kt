package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.security.core.userdetails.UsernameNotFoundException
import net.uiam.authn.domain.CustomUserDetails
import net.uiam.authz.service.IRoleService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.identity.IMembershipInternalService

/**
 * password grant 的 identifier 三段匹配（integration-scenarios 014）：
 * 有租户上下文时 username→email→phone（手机号即登录标识），租户过滤不放宽；
 * 无租户上下文保持 username-only 旧语义（系统级用途）；
 * CustomUserDetails 携带 phone/email（token claims 的自然键数据源）。
 */
class CustomUserDetailsServiceIdentifierTest {

    private val membershipRepository = mock(MembershipRepository::class.java)
    private val roleService = mock(IRoleService::class.java)
    private val membershipInternalService = mock(IMembershipInternalService::class.java)

    private val service = CustomUserDetailsServiceImpl(
        membershipRepository = membershipRepository,
        roleService = roleService,
        membershipInternalService = membershipInternalService
    )

    @Test
    fun `phone identifier resolves in tenant context and details carry natural keys`() {
        RequestContext.setTenant(202L, "crm-40101")
        try {
            // username 段落空，phone 段命中（三段匹配由 getByIdentifierInTenant 承担）
            val membership = MembershipEntity(
                id = 42L, tenantId = 202L, spaceId = 1L,
                username = "alice", phone = "13800000001", email = null, status = 1
            )
            `when`(membershipInternalService.getByIdentifierInTenant(202L, "13800000001"))
                .thenReturn(membership)
            `when`(roleService.getRolesByUser(42L)).thenReturn(emptyList())

            val details = service.loadUserByUsername("13800000001") as CustomUserDetails

            assertEquals("alice", details.username)
            assertEquals("13800000001", details.phone, "身份自然键（acme identifier 锚点）")
            assertNull(details.email, "identifier-only 账号 email 为空不报错")
        } finally {
            RequestContext.clear()
        }
    }

    @Test
    fun `no tenant context keeps legacy username-only lookup`() {
        val membership = MembershipEntity(id = 7L, tenantId = 1L, spaceId = 1L, username = "bob", status = 1)
        `when`(membershipRepository.findMembershipByUsername("bob")).thenReturn(membership)
        `when`(roleService.getRolesByUser(7L)).thenReturn(emptyList())

        val details = service.loadUserByUsername("bob") as CustomUserDetails

        assertEquals("bob", details.username)
        assertNull(details.phone)
        verify(membershipInternalService, never()).getByIdentifierInTenant(org.mockito.ArgumentMatchers.anyLong(), org.mockito.ArgumentMatchers.anyString())
    }

    @Test
    fun `unknown identifier in tenant context is not found`() {
        RequestContext.setTenant(202L, "crm-40101")
        try {
            `when`(membershipInternalService.getByIdentifierInTenant(202L, "no-such")).thenReturn(null)
            `when`(membershipRepository.findMembershipByTenantAndUsername(202L, "no-such")).thenReturn(null)

            assertThrows(UsernameNotFoundException::class.java) {
                service.loadUserByUsername("no-such")
            }
        } finally {
            RequestContext.clear()
        }
    }
}
