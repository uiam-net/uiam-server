package net.uiam.authz.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authz.domain.resp.PermissionDescriptionApplyResp
import net.uiam.authz.domain.resp.PermissionDescriptionSuggestionResp
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

/**
 * 权限描述 AI 契约测试：对外标识必须是 uuid String，禁止 Long 内部 id 泄漏到 Resp。
 * （UuidOnlyRespContractTest 做全包扫描，此处对新增契约做定点断言。）
 */
class PermissionDescriptionContractTest {

    @Test
    fun `suggestion item identifiers must be uuid strings not long`() {
        val properties = PermissionDescriptionSuggestionResp.Item::class.memberProperties.associateBy { it.name }
        assertEquals(String::class, properties.getValue("permissionId").returnType.jvmErasure)
        assertTrue(properties.keys.none { it.equals("internalId", ignoreCase = true) })
    }

    @Test
    fun `apply item identifiers must be uuid strings not long`() {
        val properties = PermissionDescriptionApplyResp.Item::class.memberProperties.associateBy { it.name }
        assertEquals(String::class, properties.getValue("permissionId").returnType.jvmErasure)
        assertTrue(properties.keys.none { it.equals("internalId", ignoreCase = true) })
    }
}
