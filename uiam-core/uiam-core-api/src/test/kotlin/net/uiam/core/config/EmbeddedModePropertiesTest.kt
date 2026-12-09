package net.uiam.core.config

import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class EmbeddedModePropertiesTest {

    @Test
    fun `disabled mode skips validation even when secrets are blank`() {
        assertDoesNotThrow { EmbeddedModeProperties(enabled = false).validateOrThrow() }
    }

    @Test
    fun `enabled mode rejects reserved system tenant code and weak secrets`() {
        val validSecret = "s".repeat(32)
        assertThrows<IllegalStateException> {
            EmbeddedModeProperties(enabled = true, tenantCode = "system", adminPassword = "ChangeMe123!", brokerClientId = "lexcorp", brokerClientSecret = validSecret).validateOrThrow()
        }
        assertThrows<IllegalStateException> {
            EmbeddedModeProperties(enabled = true, tenantCode = "default", adminPassword = "short", brokerClientId = "lexcorp", brokerClientSecret = validSecret).validateOrThrow()
        }
        assertThrows<IllegalStateException> {
            EmbeddedModeProperties(enabled = true, tenantCode = "default", adminPassword = "ChangeMe123!", brokerClientId = "lexcorp", brokerClientSecret = "too-short").validateOrThrow()
        }
        assertThrows<IllegalStateException> {
            EmbeddedModeProperties(enabled = true, tenantCode = "default", adminPassword = "ChangeMe123!", brokerClientId = "lexcorp", brokerClientSecret = validSecret, webhookUrl = "http://saas:3000/api/v1/webhooks/uiam", webhookSecret = "").validateOrThrow()
        }
    }

    @Test
    fun `enabled mode accepts valid config and derives loginClientId`() {
        val props = EmbeddedModeProperties(
            enabled = true, tenantCode = "default", adminUsername = "admin",
            adminPassword = "ChangeMe123!", brokerClientId = "lexcorp-embedded",
            brokerClientSecret = "x".repeat(32), webhookUrl = "http://saas:3000/api/v1/webhooks/uiam",
            webhookSecret = "w".repeat(32)
        )
        assertDoesNotThrow { props.validateOrThrow() }
        assertEquals("default-login-client", props.loginClientId())
    }
}
