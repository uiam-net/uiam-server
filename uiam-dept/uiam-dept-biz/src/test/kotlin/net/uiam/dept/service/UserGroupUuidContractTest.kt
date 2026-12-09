package net.uiam.dept.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import net.uiam.dept.controller.SysUserGroupController
import net.uiam.dept.controller.UserGroupController
import net.uiam.dept.domain.req.AssignGroupRolesReq
import net.uiam.dept.domain.entity.UserGroupEntity
import net.uiam.dept.domain.entity.UserGroupMemberEntity
import net.uiam.dept.domain.resp.UserGroupMemberResp
import net.uiam.dept.domain.resp.UserGroupResp
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

class UserGroupUuidContractTest {

    @Test
    fun `UserGroupEntity should expose uuid property for external identifier`() {
        val propertyNames = UserGroupEntity::class.memberProperties.map { it.name }.toSet()

        assertTrue(propertyNames.contains("uuid"))
    }

    @Test
    fun `UserGroupMemberEntity should expose uuid property for external identifier`() {
        val propertyNames = UserGroupMemberEntity::class.memberProperties.map { it.name }.toSet()

        assertTrue(propertyNames.contains("uuid"))
    }

    @Test
    fun `UserGroupResp should expose string ids for user group and tenant`() {
        val properties = UserGroupResp::class.memberProperties.associateBy { it.name }

        assertEquals(String::class, properties.getValue("id").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("tenantId").returnType.jvmErasure)
    }

    @Test
    fun `UserGroupMemberResp should expose string ids for relation group and user`() {
        val properties = UserGroupMemberResp::class.memberProperties.associateBy { it.name }

        assertEquals(String::class, properties.getValue("id").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("userGroupId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("userId").returnType.jvmErasure)
    }

    @Test
    fun `user group role contracts should expose string role identifiers`() {
        val requestProperties = AssignGroupRolesReq::class.memberProperties.associateBy { it.name }
        val serviceMethods = IUserGroupService::class.members.associateBy { it.name }
        val assignRole = serviceMethods.getValue("assignRole")
        val removeRole = serviceMethods.getValue("removeRole")

        assertEquals(List::class, requestProperties.getValue("roleIds").returnType.jvmErasure)
        assertEquals(String::class, assignRole.parameters[2].type.jvmErasure)
        assertEquals(String::class, removeRole.parameters[2].type.jvmErasure)
    }

    @Test
    fun `UserGroupController should resolve user group by uuid identifier`() {
        // RSQL 迁移后注入具体实现（listPageByFilter 携 jOOQ 类型，不进 api 契约）
        val service = mock(net.uiam.dept.service.impl.UserGroupServiceImpl::class.java)
        val controller = UserGroupController(service)
        val groupUuid = "0196f5d6-8d2c-7e4d-88c4-dfe4ee775111"

        `when`(service.getByUuid(groupUuid)).thenReturn(
            UserGroupResp(
                id = groupUuid,
                tenantId = "0196f5d6-8d2c-7e4d-88c4-dfe4ee775222",
                internalId = 1001L,
                internalTenantId = 2002L,
                code = "admins",
                name = "Admins"
            )
        )

        val result = controller.getUserGroup(groupUuid)

        assertNotNull(result)
        assertEquals(groupUuid, result.id)
    }

    @Test
    fun `UserGroupController should list members by uuid identifier`() {
        val service = mock(net.uiam.dept.service.impl.UserGroupServiceImpl::class.java)
        val controller = UserGroupController(service)
        val groupUuid = "0196f5d6-8d2c-7e4d-88c4-dfe4ee775333"

        `when`(service.listMembersByUuid(groupUuid)).thenReturn(
            listOf(
                UserGroupMemberResp(
                    id = "0196f5d6-8d2c-7e4d-88c4-dfe4ee775444",
                    userGroupId = groupUuid,
                    userId = "0196f5d6-8d2c-7e4d-88c4-dfe4ee775555"
                )
            )
        )

        val result = controller.listGroupMembers(groupUuid)

        assertEquals(1, result.data.size)
        assertEquals(groupUuid, result.data.first().userGroupId)
    }

    @Test
    fun `SysUserGroupController should accept uuid identifier for membership mutation`() {
        val service = mock(IUserGroupService::class.java)
        val controller = SysUserGroupController(service)
        val groupUuid = "0196f5d6-8d2c-7e4d-88c4-dfe4ee775666"

        `when`(service.addUsers(groupUuid, listOf("0196f5d6-8d2c-7e4d-88c4-dfe4ee775777"))).thenReturn(1)

        val result = controller.addUsersToGroup(
            groupUuid,
            mapOf("userIds" to listOf("0196f5d6-8d2c-7e4d-88c4-dfe4ee775777"))
        )

        assertEquals(1, result["addedCount"])
    }
}
