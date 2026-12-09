package net.uiam.authn.config

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SecurityConfigProvisionAccessTest {

    @Test
    fun `system admin can access provision api`() {
        assertTrue(SecurityConfig.canAccessProvisionApi(listOf("ROLE_system_admin")))
    }

    @Test
    fun `tenant provisioner can access provision api`() {
        assertTrue(
            SecurityConfig.canAccessProvisionApi(
                listOf("ROLE_tenant_provisioner", "PERM_user:create")
            )
        )
    }

    @Test
    fun `tenant admin cannot access provision api`() {
        assertFalse(SecurityConfig.canAccessProvisionApi(listOf("ROLE_tenant_admin", "ROLE_space_admin")))
    }

    @Test
    fun `empty authorities cannot access provision api`() {
        assertFalse(SecurityConfig.canAccessProvisionApi(emptyList()))
    }
}
