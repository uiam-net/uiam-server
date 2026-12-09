package net.uiam.core.controller.user

import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.PropertyNamingStrategies
import tools.jackson.databind.json.JsonMapper
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.service.user.ISpaceService

class SpaceControllerResponseNamingTest {

    private val objectMapper = JsonMapper.builder()
        .findAndAddModules()
        .propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
        .build()

    @Test
    fun `user spaces response should use current_space as top level field`() {
        val spaceService = mock(ISpaceService::class.java)
        val controller = SpaceController(spaceService)
        val space = SpaceResp(
            id = "space-uuid-1",
            internalId = 101L,
            code = "default",
            name = "默认空间",
            tenantId = "tenant-uuid-1",
            internalTenantId = 201L,
            description = "默认空间描述",
            status = 1,
            createdAt = "2026-05-10T10:00:00Z",
            updatedAt = "2026-05-10T10:00:00Z"
        )

        `when`(spaceService.getSpacesByUser(1L, 2L)).thenReturn(listOf(space))
        RequestContext.setTenantId(1L)
        RequestContext.setUserId(2L)

        try {
            val response = controller.getUserSpaces()
            val json = objectMapper.writeValueAsString(response)

            assertTrue(json.contains("\"current_space\""))
            assertFalse(json.contains("\"currentSpace\""))
        } finally {
            RequestContext.clear()
        }
    }
}
