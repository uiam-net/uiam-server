package net.uiam.authz.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authz.controller.TenantPermissionController
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.domain.resp.PermissionResp
import kotlin.reflect.full.declaredFunctions
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

/**
 * 权限模块 UUID 契约测试
 *
 * 注：原文件含一个 TenantPermissionServiceImpl 行为测试，依赖 jOOQ 重构前的
 * ITenantMapper / ISpaceMapper / PermissionLookupService / DSLContext 等已删除的抽象。
 * 该测试按新 Repository 结构重写后再补回。此处保留纯反射契约测试。
 */
class PermissionUuidContractTest {

    @Test
    fun `permission entity and response should expose uuid identifiers`() {
        val entityPropertyNames = PermissionEntity::class.memberProperties.map { it.name }.toSet()
        val properties = PermissionResp::class.memberProperties.associateBy { it.name }

        assertTrue(entityPropertyNames.contains("uuid"))
        assertEquals(String::class, properties.getValue("id").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("tenantId").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalTenantId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("spaceId").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalSpaceId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("parentId").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalParentId").returnType.jvmErasure)
    }

    @Test
    fun `permission entity should expose internal and public identifiers`() {
        val properties = PermissionEntity::class.memberProperties.associateBy { it.name }
        assertEquals(Long::class, properties.getValue("id").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("uuid").returnType.jvmErasure)
    }

    @Test
    fun `tenant permission controller should accept string permission identifiers`() {
        assertFunctionParameterType(TenantPermissionController::class, "getPermission", "permissionId", String::class)
        assertFunctionParameterType(TenantPermissionController::class, "updatePermission", "permissionId", String::class)
        assertFunctionParameterType(TenantPermissionController::class, "deletePermission", "permissionId", String::class)
        assertFunctionParameterType(TenantPermissionController::class, "activatePermission", "permissionId", String::class)
        assertFunctionParameterType(TenantPermissionController::class, "deactivatePermission", "permissionId", String::class)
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
