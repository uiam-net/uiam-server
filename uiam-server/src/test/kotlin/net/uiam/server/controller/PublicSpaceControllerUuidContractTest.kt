package net.uiam.server.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import kotlin.reflect.full.declaredFunctions
import kotlin.reflect.jvm.jvmErasure

class PublicSpaceControllerUuidContractTest {

    @Test
    fun `PublicSpaceController should accept string path identifier`() {
        val method = PublicSpaceController::class.declaredFunctions.first { it.name == "getSpaceById" }
        val pathIdParameter = method.parameters[1]

        assertEquals(String::class, pathIdParameter.type.jvmErasure)
    }
}
