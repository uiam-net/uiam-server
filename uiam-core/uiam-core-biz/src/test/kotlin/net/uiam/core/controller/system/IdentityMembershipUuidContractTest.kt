package net.uiam.core.controller.system

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.core.domain.entity.AccountTransferEntity
import net.uiam.core.domain.entity.IdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.req.PositionAccountCreateReq
import net.uiam.core.domain.req.PositionTransferReq
import net.uiam.core.domain.resp.AccountTransferResp
import net.uiam.core.domain.resp.IdentityResp
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.service.identity.IIdentityBaseService
import net.uiam.core.service.identity.IIdentityInternalService
import net.uiam.core.service.identity.IMembershipBaseService
import kotlin.reflect.KClass
import kotlin.reflect.KFunction
import kotlin.reflect.full.declaredFunctions
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

class IdentityMembershipUuidContractTest {

    @Test
    fun `identity membership and transfer entities should expose uuid property`() {
        assertTrue(IdentityEntity::class.memberProperties.any { it.name == "uuid" })
        assertTrue(MembershipEntity::class.memberProperties.any { it.name == "uuid" })
        assertTrue(AccountTransferEntity::class.memberProperties.any { it.name == "uuid" })
    }

    @Test
    fun `identity membership and transfer responses should expose string identifiers`() {
        val identityProperties = IdentityResp::class.memberProperties.associateBy { it.name }
        val membershipProperties = MembershipResp::class.memberProperties.associateBy { it.name }
        val transferProperties = AccountTransferResp::class.memberProperties.associateBy { it.name }

        assertEquals(String::class, identityProperties.getValue("id").returnType.jvmErasure)
        assertEquals(String::class, membershipProperties.getValue("id").returnType.jvmErasure)
        assertEquals(String::class, membershipProperties.getValue("tenantId").returnType.jvmErasure)
        assertEquals(String::class, membershipProperties.getValue("spaceId").returnType.jvmErasure)
        assertEquals(String::class, membershipProperties.getValue("identityId").returnType.jvmErasure)
        assertEquals(Long::class, membershipProperties.getValue("internalId").returnType.jvmErasure)
        assertEquals(Long::class, membershipProperties.getValue("internalTenantId").returnType.jvmErasure)
        assertEquals(Long::class, membershipProperties.getValue("internalSpaceId").returnType.jvmErasure)
        assertEquals(Long::class, membershipProperties.getValue("internalIdentityId").returnType.jvmErasure)
        assertEquals(String::class, transferProperties.getValue("id").returnType.jvmErasure)
        assertEquals(String::class, transferProperties.getValue("membershipId").returnType.jvmErasure)
        assertEquals(String::class, transferProperties.getValue("fromIdentityId").returnType.jvmErasure)
        assertEquals(String::class, transferProperties.getValue("toIdentityId").returnType.jvmErasure)
        assertEquals(String::class, transferProperties.getValue("operatedBy").returnType.jvmErasure)
    }

    @Test
    fun `position account requests should accept uuid identifiers`() {
        val createProperties = PositionAccountCreateReq::class.memberProperties.associateBy { it.name }
        val transferProperties = PositionTransferReq::class.memberProperties.associateBy { it.name }

        assertEquals(String::class, createProperties.getValue("identityId").returnType.jvmErasure)
        assertEquals(String::class, transferProperties.getValue("toIdentityId").returnType.jvmErasure)
    }

    @Test
    fun `uuid facing controllers should use string path parameters`() {
        assertFunctionParameterType(
            controller = IdentityController::class,
            methodName = "getIdentity",
            parameterName = "id",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = IdentityController::class,
            methodName = "updateIdentity",
            parameterName = "id",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = IdentityController::class,
            methodName = "disableIdentity",
            parameterName = "id",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = IdentityController::class,
            methodName = "listMemberships",
            parameterName = "id",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = ExternalMemberController::class,
            methodName = "disableExternalMember",
            parameterName = "membershipId",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = PositionAccountController::class,
            methodName = "transferPositionAccount",
            parameterName = "membershipId",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = PositionAccountController::class,
            methodName = "getTransferHistory",
            parameterName = "membershipId",
            expectedType = String::class
        )
    }

    @Test
    fun `identity and membership services should provide uuid lookup methods`() {
        assertFunctionParameterType(
            controller = IIdentityBaseService::class,
            methodName = "getByUuid",
            parameterName = "uuid",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = IIdentityBaseService::class,
            methodName = "updateByUuid",
            parameterName = "uuid",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = IIdentityBaseService::class,
            methodName = "disableByUuid",
            parameterName = "uuid",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = IIdentityBaseService::class,
            methodName = "listMembershipsByUuid",
            parameterName = "uuid",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = IMembershipBaseService::class,
            methodName = "getByUuid",
            parameterName = "uuid",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = IMembershipBaseService::class,
            methodName = "updateByUuid",
            parameterName = "uuid",
            expectedType = String::class
        )
        assertFunctionParameterType(
            controller = IIdentityInternalService::class,
            methodName = "getEntityByUuid",
            parameterName = "uuid",
            expectedType = String::class
        )
    }

    private fun assertFunctionParameterType(
        controller: KClass<*>,
        methodName: String,
        parameterName: String,
        expectedType: KClass<*>
    ) {
        val method = controller.declaredFunctions.firstOrNull { function ->
            function.name == methodName && function.parameters.any { it.name == parameterName }
        } ?: throw NoSuchElementException("方法不存在: ${controller.simpleName}.$methodName($parameterName)")

        val parameter = method.parameters.first { it.name == parameterName }
        assertEquals(expectedType, parameter.type.jvmErasure)
    }
}
