package net.uiam.authz.engine

import kotlin.test.assertEquals
import kotlin.test.assertNull
import org.junit.jupiter.api.Test
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.enums.PolicyEffectEnum

/**
 * 授权模型枚举解析测试（多模型权限系统 Task 4）
 */
class AuthzModelTypeEnumTest {

    @Test
    fun `fromCode parses stored lowercase codes`() {
        assertEquals(AuthzModelTypeEnum.RBAC, AuthzModelTypeEnum.fromCode("rbac"))
        assertEquals(AuthzModelTypeEnum.ABAC, AuthzModelTypeEnum.fromCode("abac"))
        assertEquals(AuthzModelTypeEnum.ACL, AuthzModelTypeEnum.fromCode("acl"))
    }

    @Test
    fun `fromCode is case insensitive`() {
        assertEquals(AuthzModelTypeEnum.RBAC, AuthzModelTypeEnum.fromCode("RBAC"))
        assertEquals(AuthzModelTypeEnum.ABAC, AuthzModelTypeEnum.fromCode("Abac"))
    }

    @Test
    fun `fromCode returns null for unknown or blank values`() {
        assertNull(AuthzModelTypeEnum.fromCode("zanzibar"))
        assertNull(AuthzModelTypeEnum.fromCode(""))
        assertNull(AuthzModelTypeEnum.fromCode(null))
    }

    @Test
    fun `codes align with tenant_spaces authz_model column values`() {
        // 列默认值 'rbac' 必须能被解析回落，保证 DDL 默认与枚举一致
        assertEquals(AuthzModelTypeEnum.RBAC, AuthzModelTypeEnum.fromCode("rbac"))
    }

    @Test
    fun `policy effect parses stored values`() {
        assertEquals(PolicyEffectEnum.PERMIT, PolicyEffectEnum.fromString("PERMIT"))
        assertEquals(PolicyEffectEnum.DENY, PolicyEffectEnum.fromString("deny"))
        assertNull(PolicyEffectEnum.fromString("ALLOW"))
        assertNull(PolicyEffectEnum.fromString(null))
    }
}
