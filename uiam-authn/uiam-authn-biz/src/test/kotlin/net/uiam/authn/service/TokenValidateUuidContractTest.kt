package net.uiam.authn.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import net.uiam.authn.domain.resp.TokenValidateResp
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

class TokenValidateUuidContractTest {

    @Test
    fun `token validate response should expose uuid identifiers and hide internal ids`() {
        val properties = TokenValidateResp::class.memberProperties.associateBy { it.name }

        assertEquals(String::class, properties.getValue("userId").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalUserId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("tenantId").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalTenantId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("spaceId").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalSpaceId").returnType.jvmErasure)
    }
}
