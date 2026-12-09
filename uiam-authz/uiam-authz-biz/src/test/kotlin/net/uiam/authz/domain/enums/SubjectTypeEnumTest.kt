package net.uiam.authz.domain.enums

import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import net.uiam.authz.domain.enums.SubjectTypeEnum.GROUP
import net.uiam.authz.domain.enums.SubjectTypeEnum.MACHINE
import net.uiam.authz.domain.enums.SubjectTypeEnum.ORGANIZATION
import net.uiam.authz.domain.enums.SubjectTypeEnum.USER
import net.uiam.authz.domain.enums.SubjectTypeEnum.Companion.DIRECT_ROLE_SUBJECT_TYPES as DIRECT_TYPES
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * [SubjectTypeEnum] 测试（P1 机器主体扩展）。
 *
 * 验证 MACHINE 枚举值的加入不破坏现有行为，且 DIRECT_ROLE_SUBJECT_TYPES
 * 集合正确——这是角色加载查询（selectAllEffectiveRoles / findRoleIdsByUser /
 * selectDirectUserRoles / findByDirectUserId）依赖的契约。
 *
 * @author UIAM Team
 */
@DisplayName("SubjectTypeEnum - 机器主体扩展")
class SubjectTypeEnumTest {

    @Nested
    @DisplayName("MACHINE 枚举值")
    inner class MachineValue {

        @Test
        fun `MACHINE 是有效的枚举值`() {
            assertEquals("MACHINE", MACHINE.name)
        }

        @Test
        fun `fromString 能解析 MACHINE（大小写不敏感）`() {
            assertEquals(MACHINE, SubjectTypeEnum.fromString("MACHINE"))
            assertEquals(MACHINE, SubjectTypeEnum.fromString("machine"))
            assertEquals(MACHINE, SubjectTypeEnum.fromString("Machine"))
        }

        @Test
        fun `fromString 对未知值返回 null（向前兼容）`() {
            assertNull(SubjectTypeEnum.fromString("AGENT"))
            assertNull(SubjectTypeEnum.fromString("SERVICE_ACCOUNT"))
            assertNull(SubjectTypeEnum.fromString(null))
            assertNull(SubjectTypeEnum.fromString(""))
        }

        @Test
        fun `现有 USER ORGANIZATION GROUP 仍可解析（回归保护）`() {
            assertEquals(USER, SubjectTypeEnum.fromString("USER"))
            assertEquals(ORGANIZATION, SubjectTypeEnum.fromString("ORGANIZATION"))
            assertEquals(GROUP, SubjectTypeEnum.fromString("GROUP"))
        }
    }

    @Nested
    @DisplayName("DIRECT_ROLE_SUBJECT_TYPES 集合")
    inner class DirectRoleSubjectTypes {

        @Test
        fun `集合包含 USER 和 MACHINE（机器主体可持有直接角色）`() {
            assertTrue(USER in DIRECT_TYPES)
            assertTrue(MACHINE in DIRECT_TYPES)
        }

        @Test
        fun `集合不含 ORGANIZATION 和 GROUP（它们走独立继承路径）`() {
            assertFalse(ORGANIZATION in DIRECT_TYPES)
            assertFalse(GROUP in DIRECT_TYPES)
        }

        @Test
        fun `集合恰好两个元素（防止误加）`() {
            assertEquals(2, DIRECT_TYPES.size)
        }

        @Test
        fun `集合的 name 列表可用于 jOOQ IN 查询`() {
            // 这是 SubjectRoleRepository/PermissionRepository 实际使用的形态
            val names = DIRECT_TYPES.map { it.name }
            assertEquals(listOf("USER", "MACHINE"), names)
        }
    }

    @Nested
    @DisplayName("历史数据兼容性")
    inner class BackwardCompatibility {

        @Test
        fun `subject_type=USER 的历史服务账号角色行仍能被集合查询命中`() {
            // 模拟：旧服务账号角色行存成 USER，新分配用 MACHINE
            // 集合 {USER, MACHINE} 同时命中两者
            val historicalRowType = "USER"
            val newRowType = "MACHINE"
            val querySet = DIRECT_TYPES.map { it.name }

            assertTrue(historicalRowType in querySet, "历史 USER 行应被命中")
            assertTrue(newRowType in querySet, "新 MACHINE 行应被命中")
        }
    }
}
