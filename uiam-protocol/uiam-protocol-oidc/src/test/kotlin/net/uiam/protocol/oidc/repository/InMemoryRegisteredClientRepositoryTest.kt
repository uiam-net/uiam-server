package net.uiam.protocol.oidc.repository

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertNotNull

class InMemoryRegisteredClientRepositoryTest {

    @Test
    fun `should expose default localhost 8081 redirect uris`() {
        val repository = InMemoryRegisteredClientRepository()

        val client = repository.findByClientId("any-client-id")

        assertNotNull(client)
        assertContains(client.redirectUris, "http://localhost:8081/authorized")
        assertContains(client.postLogoutRedirectUris, "http://localhost:8081/logged-out")
    }
}
