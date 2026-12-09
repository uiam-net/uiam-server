package net.uiam.authz.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authz.domain.resp.PermissionExplainResp
import net.uiam.authz.domain.resp.RoleSummarySuggestionResp
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

/**
 * 权限解释/角色摘要契约测试：对外标识必须是 uuid String，禁止 Long 内部 id 泄漏到 Resp。
 */
class PermissionExplainContractTest {

    @Test
    fun `explain resp identifiers must be uuid strings`() {
        val properties = PermissionExplainResp::class.memberProperties.associateBy { it.name }
        assertEquals(String::class, properties.getValue("userId").returnType.jvmErasure)
        assertTrue(properties.keys.none { it.equals("internalId", ignoreCase = true) })
    }

    @Test
    fun `role summary resp identifiers must be uuid strings`() {
        val properties = RoleSummarySuggestionResp::class.memberProperties.associateBy { it.name }
        assertEquals(String::class, properties.getValue("roleId").returnType.jvmErasure)
        assertTrue(properties.keys.none { it.equals("internalId", ignoreCase = true) })
    }
}
