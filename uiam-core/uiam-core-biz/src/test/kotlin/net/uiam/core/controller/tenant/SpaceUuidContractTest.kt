package net.uiam.core.controller.tenant

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.core.controller.system.ExternalMemberController
import net.uiam.core.controller.system.PositionAccountController
import net.uiam.core.controller.tenant.InvitationController
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.SpaceInvitationEntity
import net.uiam.core.domain.resp.SpaceInvitationResp
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.service.user.ISpaceService
import kotlin.reflect.KClass
import kotlin.reflect.full.declaredFunctions
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

class SpaceUuidContractTest {

    @Test
    fun `SpaceEntity should expose uuid property for external identifier`() {
        val propertyNames = SpaceEntity::class.memberProperties.map { it.name }.toSet()

        org.junit.jupiter.api.Assertions.assertTrue(propertyNames.contains("uuid"))
    }

    @Test
    fun `SpaceResp should expose string ids for space and tenant`() {
        val properties = SpaceResp::class.memberProperties.associateBy { it.name }

        assertEquals(String::class, properties.getValue("id").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("tenantId").returnType.jvmErasure)
    }

    @Test
    fun `SpaceController getSpace should treat uuid path as identifier instead of parsing long`() {
        // RSQL 迁移后注入具体实现（pageListByFilter 携 jOOQ 类型，不进 api 契约）
        val controller = SpaceController(
            mock(net.uiam.core.service.impl.user.SpaceServiceImpl::class.java),
            mock(tools.jackson.databind.json.JsonMapper::class.java)
        )

        val exception = assertThrows(NoSuchElementException::class.java) {
            controller.getSpace("0196f5d6-8d2c-7e4d-88c4-dfe4ee774111")
        }

        org.junit.jupiter.api.Assertions.assertTrue(exception.message!!.contains("空间不存在"))
    }

    @Test
    fun `system space sub-resource controllers should accept uuid path identifiers`() {
        assertPathVariableType(
            controller = ExternalMemberController::class,
            methodName = "createExternalMember",
            parameterName = "spaceId",
            expectedType = String::class
        )
        assertPathVariableType(
            controller = PositionAccountController::class,
            methodName = "createPositionAccount",
            parameterName = "spaceId",
            expectedType = String::class
        )
    }

    @Test
    fun `space invitation dto should expose string space and tenant identifiers`() {
        val properties = SpaceInvitationResp::class.memberProperties.associateBy { it.name }

        assertEquals(String::class, properties.getValue("id").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("spaceId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("tenantId").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalSpaceId").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalTenantId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("createdBy").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalCreatedBy").returnType.jvmErasure)
    }

    @Test
    fun `space invitation entity should use snowflake bigint ids`() {
        // jOOQ 重构后实体不再携带 MyBatis-Plus @TableId 注解，
        // 主键策略由 jOOQ/Dialect 层处理。这里只校验 id 仍为 Snowflake Long。
        val idProperty = SpaceInvitationEntity::class.memberProperties.firstOrNull { it.name == "id" }
            ?: throw NoSuchElementException("SpaceInvitationEntity lacks id property")

        assertEquals(Long::class, idProperty.returnType.jvmErasure,
            "SpaceInvitationEntity.id should be Long (snowflake bigint)")
    }

    @Test
    fun `invitation controller should accept uuid identifiers`() {
        val property = InvitationController.CreateInvitationRequest::class.memberProperties
            .first { it.name == "spaceId" }
        assertEquals(String::class, property.returnType.jvmErasure)

        assertPathVariableType(
            controller = InvitationController::class,
            methodName = "listInvitations",
            parameterName = "spaceIdParam",
            expectedType = String::class
        )
        assertPathVariableType(
            controller = InvitationController::class,
            methodName = "disableInvitation",
            parameterName = "id",
            expectedType = String::class
        )
    }

    @Test
    fun `invitation controller should forward invitation uuid to service`() {
        val invitationService = mock(net.uiam.core.service.space.ISpaceInvitationService::class.java)
        val spaceService = mock(ISpaceService::class.java)
        val controller = InvitationController(invitationService, spaceService)
        val invitationUuid = "01971d83-86fa-72d7-84e2-111111111111"

        `when`(invitationService.disableInvitation(invitationUuid)).thenReturn(
            SpaceInvitationResp(
                id = invitationUuid,
                spaceId = "01971d83-86fa-72d7-84e2-222222222222",
                tenantId = "01971d83-86fa-72d7-84e2-333333333333",
                code = "DISABLED-INVITE",
                status = 0
            )
        )

        val result = controller.disableInvitation(invitationUuid)

        assertEquals(invitationUuid, result.id)
        assertEquals(0, result.status)
        verify(invitationService).disableInvitation(invitationUuid)
    }

    private fun assertPathVariableType(
        controller: KClass<*>,
        methodName: String,
        parameterName: String,
        expectedType: KClass<*>
    ) {
        val method = controller.declaredFunctions.first { it.name == methodName }
        val parameter = method.parameters.first { it.name == parameterName }

        assertEquals(expectedType, parameter.type.jvmErasure)
    }
}
