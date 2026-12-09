package net.uiam.server.e2e.bootstrap

import org.junit.jupiter.api.Test
import tools.jackson.databind.ObjectMapper
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class E2eBootstrapTest {

    @Test
    fun `initialized system is rejected with run-e2e hint`() {
        val ex = assertFailsWith<IllegalStateException> {
            E2eBootstrap.requireFreshSystem(ObjectMapper().readTree("""{"initialized":true}"""))
        }
        assertTrue(ex.message?.contains("scripts/run-e2e.sh") == true)
    }

    @Test
    fun `fresh system passes`() =
        E2eBootstrap.requireFreshSystem(ObjectMapper().readTree("""{"initialized":false}"""))
}
