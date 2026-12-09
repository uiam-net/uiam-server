package net.uiam.core.controller.system

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.data.redis.core.HashOperations
import org.springframework.data.redis.core.RedisTemplate
import net.uiam.core.context.RequestContext
import net.uiam.core.controller.tenant.TenantSessionController
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantService
import kotlin.reflect.full.declaredFunctions
import kotlin.reflect.jvm.jvmErasure

class SessionControllerUuidContractTest {

    @Test
    fun `session controllers should keep string path identifiers`() {
        assertFunctionParameterType(SessionController::class, "getSessionDetail", "userId", String::class)
        assertFunctionParameterType(SessionController::class, "revokeSession", "userId", String::class)
        assertFunctionParameterType(SessionController::class, "revokeAllUserSessions", "userId", String::class)
        assertFunctionParameterType(TenantSessionController::class, "getTenantSessionDetail", "userId", String::class)
        assertFunctionParameterType(TenantSessionController::class, "revokeTenantSession", "userId", String::class)
    }

    @Test
    fun `system session list should expose membership uuid instead of internal id`() {
        val redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, String>
        val hashOperations = mock(HashOperations::class.java) as HashOperations<String, String, String>
        val membershipBaseService = mock(IMembershipBaseService::class.java)
        val roleCheckService = mock(IRoleCheckService::class.java)
        val controller = SessionController(redisTemplate, membershipBaseService, roleCheckService)
        val membershipUuid = "01971d83-86fa-72d7-84e2-777777777777"

        `when`(roleCheckService.isSystemAdmin()).thenReturn(true)
        `when`(redisTemplate.keys("session:user:*")).thenReturn(setOf("session:user:101"))
        `when`(redisTemplate.opsForHash<String, String>()).thenReturn(hashOperations)
        `when`(hashOperations.entries("session:user:101")).thenReturn(
            mapOf("sess-1" to """{"deviceType":"web","deviceName":"Chrome","ipAddress":"127.0.0.1","createdAt":1,"lastActivityAt":2}""")
        )
        `when`(membershipBaseService.getById(101L)).thenReturn(
            MembershipResp(
                id = membershipUuid,
                internalId = 101L,
                tenantId = "01971d83-86fa-72d7-84e2-888888888888",
                internalTenantId = 201L,
                spaceId = "01971d83-86fa-72d7-84e2-999999999999",
                internalSpaceId = 301L,
                username = "alice",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                createdAt = null,
                updatedAt = null
            )
        )

        val page = controller.listSessions(1, 20, null, null)

        assertEquals(membershipUuid, page.data.single().userId)
    }

    @Test
    fun `tenant session detail should resolve membership uuid back to internal session key`() {
        val redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, String>
        val hashOperations = mock(HashOperations::class.java) as HashOperations<String, String, String>
        val membershipBaseService = mock(IMembershipBaseService::class.java)
        val tenantService = mock(ITenantService::class.java)
        val roleCheckService = mock(IRoleCheckService::class.java)
        val controller = TenantSessionController(redisTemplate, membershipBaseService, tenantService, roleCheckService)
        val membershipUuid = "01971d83-86fa-72d7-84e2-aaaaaaaaaaaa"

        `when`(roleCheckService.isTenantAdmin()).thenReturn(true)
        `when`(redisTemplate.opsForHash<String, String>()).thenReturn(hashOperations)
        `when`(membershipBaseService.getByUuid(membershipUuid)).thenReturn(
            MembershipResp(
                id = membershipUuid,
                internalId = 101L,
                tenantId = "01971d83-86fa-72d7-84e2-bbbbbbbbbbbb",
                internalTenantId = 201L,
                spaceId = "01971d83-86fa-72d7-84e2-cccccccccccc",
                internalSpaceId = 301L,
                username = "alice",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                createdAt = null,
                updatedAt = null
            )
        )
        `when`(tenantService.getTenantByCode("acme")).thenReturn(TenantResp(id = "tenant-uuid", internalId = 201L, code = "acme"))
        `when`(
            hashOperations.get(eq("session:user:101"), eq("sess-1"))
        ).thenReturn("""{"deviceType":"web","deviceName":"Chrome","ipAddress":"127.0.0.1","createdAt":1,"lastActivityAt":2}""")

        RequestContext.setTenantCode("acme")

        try {
            val result = controller.getTenantSessionDetail(membershipUuid, "sess-1")
            assertEquals(membershipUuid, result.userId)
        } finally {
            RequestContext.clear()
        }

        verify(hashOperations).get("session:user:101", "sess-1")
    }

    private fun assertFunctionParameterType(
        controller: kotlin.reflect.KClass<*>,
        methodName: String,
        parameterName: String,
        expectedType: kotlin.reflect.KClass<*>
    ) {
        val method = controller.declaredFunctions.firstOrNull { function ->
            function.name == methodName && function.parameters.any { it.name == parameterName }
        } ?: throw NoSuchElementException("方法不存在: ${controller.simpleName}.$methodName($parameterName)")

        val parameter = method.parameters.first { it.name == parameterName }
        assertEquals(expectedType, parameter.type.jvmErasure)
    }
}
