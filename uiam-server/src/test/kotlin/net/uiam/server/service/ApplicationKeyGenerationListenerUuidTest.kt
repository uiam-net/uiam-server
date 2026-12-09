package net.uiam.server.service

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authn.listener.ApplicationKeyGenerationListener
import net.uiam.authn.service.IApplicationKeyService

class ApplicationKeyGenerationListenerUuidTest {

    @Test
    fun `should depend on application key service for uuid-aware provisioning`() {
        val constructorParameterTypes = ApplicationKeyGenerationListener::class.java.declaredConstructors
            .single()
            .parameterTypes
            .toList()

        assertTrue(constructorParameterTypes.contains(IApplicationKeyService::class.java))
    }
}
