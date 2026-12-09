package net.uiam.authn.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authn.domain.convert.toUserDeviceResp
import net.uiam.authn.domain.entity.DevicePolicyEntity
import net.uiam.authn.domain.entity.UserDeviceEntity
import net.uiam.authn.domain.entity.WebAuthnChallengeEntity
import net.uiam.authn.domain.entity.WebAuthnCredentialEntity
import net.uiam.authn.domain.resp.DeviceResp
import net.uiam.authn.domain.resp.UserDeviceResp
import java.time.OffsetDateTime
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

class DeviceUuidContractTest {

    @Test
    fun `device responses should expose uuid identifiers and hide internal ids`() {
        val userDeviceProperties = UserDeviceResp::class.memberProperties.associateBy { it.name }
        assertEquals(String::class, userDeviceProperties.getValue("id").returnType.jvmErasure)
        assertEquals(Long::class, userDeviceProperties.getValue("internalId").returnType.jvmErasure)

        val deviceProperties = DeviceResp::class.memberProperties.associateBy { it.name }
        assertEquals(String::class, deviceProperties.getValue("id").returnType.jvmErasure)
        assertEquals(Long::class, deviceProperties.getValue("internalId").returnType.jvmErasure)
        assertEquals(String::class, deviceProperties.getValue("userId").returnType.jvmErasure)
        assertEquals(Long::class, deviceProperties.getValue("internalUserId").returnType.jvmErasure)
    }

    @Test
    fun `device related authn entities should declare uuid columns`() {
        listOf(
            UserDeviceEntity::class,
            DevicePolicyEntity::class,
            WebAuthnCredentialEntity::class,
            WebAuthnChallengeEntity::class
        ).forEach { entityClass ->
            assertTrue(
                entityClass.memberProperties.any { it.name == "uuid" },
                "${entityClass.simpleName} should declare uuid column"
            )
        }
    }

    @Test
    fun `user device convert should expose uuid as external id`() {
        val now = OffsetDateTime.now()
        val entity = UserDeviceEntity(
            id = 88L,
            uuid = "01972c34-7f9e-7a58-a887-aaaaaaaaaaaa",
            userId = 101L,
            deviceType = UserDeviceEntity.DEVICE_TYPE_WEB,
            deviceName = "Chrome",
            isCurrent = true,
            lastActiveAt = now,
            isRevoked = false,
            isTrusted = true
        )

        val result = entity.toUserDeviceResp()

        assertEquals(entity.uuid, result.id)
        assertEquals(entity.id, result.internalId)
    }
}
