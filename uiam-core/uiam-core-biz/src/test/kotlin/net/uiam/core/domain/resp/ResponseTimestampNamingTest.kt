package net.uiam.core.domain.resp

import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class ResponseTimestampNamingTest {

    private val objectMapper = JsonMapper.builder().findAndAddModules().build()

    @Test
    fun `user response should expose created_at instead of create_time`() {
        val json = objectMapper.writeValueAsString(
            UserResp(
                id = "user-1",
                createdAt = null
            )
        )

        assertTrue(json.contains("\"created_at\""))
        assertFalse(json.contains("\"create_time\""))
    }

    @Test
    fun `tenant response should expose created_at instead of create_time`() {
        val json = objectMapper.writeValueAsString(
            TenantResp(
                id = "tenant-1",
                code = "acme",
                name = "Acme",
                createdAt = null
            )
        )

        assertTrue(json.contains("\"created_at\""))
        assertFalse(json.contains("\"create_time\""))
    }
}
