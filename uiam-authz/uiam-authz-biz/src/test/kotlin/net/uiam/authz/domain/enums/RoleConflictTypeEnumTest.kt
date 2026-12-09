package net.uiam.authz.domain.enums

import kotlin.test.assertEquals
import kotlin.test.assertNull
import org.junit.jupiter.api.Test

/**
 * 角色互斥约束类型枚举测试（RBAC2 SoD）。
 */
class RoleConflictTypeEnumTest {

    @Test
    fun `fromCode parses codes case-insensitively`() {
        assertEquals(RoleConflictTypeEnum.SSD, RoleConflictTypeEnum.fromCode("ssd"))
        assertEquals(RoleConflictTypeEnum.SSD, RoleConflictTypeEnum.fromCode("SSD"))
        assertEquals(RoleConflictTypeEnum.DSD, RoleConflictTypeEnum.fromCode("dsd"))
        assertEquals(RoleConflictTypeEnum.DSD, RoleConflictTypeEnum.fromCode(" Dsd ".trim()))
    }

    @Test
    fun `fromCode rejects unknown and null values`() {
        assertNull(RoleConflictTypeEnum.fromCode("mixed"))
        assertNull(RoleConflictTypeEnum.fromCode(""))
        assertNull(RoleConflictTypeEnum.fromCode(null))
    }

    @Test
    fun `codes are lowercase storage values`() {
        assertEquals("ssd", RoleConflictTypeEnum.SSD.code)
        assertEquals("dsd", RoleConflictTypeEnum.DSD.code)
    }
}
