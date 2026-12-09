package net.uiam.gateway

import org.junit.jupiter.api.assertThrows
import net.uiam.gateway.api.GatewayAdapter
import net.uiam.gateway.api.GatewayCapability
import net.uiam.gateway.api.GatewayConfigInput
import net.uiam.gateway.api.GatewayConfigResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class GatewayAdapterRegistryTest {

    private fun fake(id: String) = object : GatewayAdapter {
        override val id = id
        override val displayName = "Fake $id"
        override val version = "0.0.1"
        override fun capabilities() = setOf(GatewayCapability.ROUTE_PLUGIN_CONFIG)
        override fun generateConfig(input: GatewayConfigInput) =
            GatewayConfigResult(id, "yaml", emptyList(), emptyList())
    }

    @Test
    fun `lists adapters sorted by id and resolves by id`() {
        val registry = GatewayAdapterRegistry(listOf(fake("zeta"), fake("alpha")))
        assertEquals(listOf("alpha", "zeta"), registry.list().map { it.id })
        assertEquals("Fake alpha", registry.get("alpha")?.displayName)
        assertNull(registry.get("missing"))
    }

    @Test
    fun `duplicate id fails fast`() {
        val ex = assertThrows<IllegalStateException> { GatewayAdapterRegistry(listOf(fake("dup"), fake("dup"))) }
        assertTrue(ex.message!!.contains("dup"))
    }
}
