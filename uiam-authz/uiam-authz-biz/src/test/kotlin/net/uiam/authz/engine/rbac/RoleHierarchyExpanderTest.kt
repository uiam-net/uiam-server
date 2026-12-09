package net.uiam.authz.engine.rbac

import kotlin.test.assertEquals
import org.junit.jupiter.api.Test
import net.uiam.authz.domain.entity.RoleEntity

/**
 * RBAC1 角色继承链展开器测试：多层上溯 / 环安全 / 深度上限 / 去重。
 */
class RoleHierarchyExpanderTest {

    private fun role(id: Long, parent: Long? = null, code: String = "r$id") =
        RoleEntity(id = id, code = code, parentRoleId = parent)

    @Test
    fun `expands multi level ancestors breadth first`() {
        // 持有 10(→5→1)；20(→5)。期望：10, 20, 5, 1（入参在前，祖先按层序）
        val held = listOf(role(10, parent = 5), role(20, parent = 5))
        val loaded = mapOf(
            5L to role(5, parent = 1),
            1L to role(1),
        )

        val expanded = RoleHierarchyExpander.expand(held) { ids -> ids.mapNotNull { loaded[it] } }

        assertEquals(listOf(10L, 20L, 5L, 1L), expanded.map { it.id })
    }

    @Test
    fun `cycle in stored data terminates safely`() {
        // 数据被改坏成 1↔2 环：visited 语义（已见集合）截断，不死循环
        val held = listOf(role(1, parent = 2))
        val loaded = mapOf(
            2L to role(2, parent = 1),
        )

        val expanded = RoleHierarchyExpander.expand(held) { ids -> ids.mapNotNull { loaded[it] } }

        assertEquals(setOf(1L, 2L), expanded.map { it.id }.toSet())
    }

    @Test
    fun `self parent cycle terminates safely`() {
        val held = listOf(role(1, parent = 1))

        val expanded = RoleHierarchyExpander.expand(held) { ids -> ids.mapNotNull { role(it, parent = it) } }

        assertEquals(setOf(1L), expanded.map { it.id }.toSet())
    }

    @Test
    fun `depth cap stops pathological chains`() {
        // 无限长链 loader：永远返回指向新 id 的角色，展开必须在 MAX_DEPTH 截断
        val held = listOf(role(1, parent = 2))
        val loader: (List<Long>) -> List<RoleEntity> = { ids -> ids.map { role(it, parent = it + 1) } }

        val expanded = RoleHierarchyExpander.expand(held, loader)

        assertEquals(RoleHierarchyExpander.MAX_DEPTH, expanded.size, "深度上限截断（含入参层）")
    }

    @Test
    fun `no parent roles pass through unchanged without loader calls`() {
        val held = listOf(role(1), role(2))
        var loaderCalls = 0

        val expanded = RoleHierarchyExpander.expand(held) { ids -> loaderCalls++; emptyList() }

        assertEquals(held, expanded)
        assertEquals(0, loaderCalls, "无父链不应触发加载")
    }

    @Test
    fun `missing ancestors just break the chain`() {
        // 父角色已删（loader 查不到）：断链，子角色保留自身
        val held = listOf(role(10, parent = 99))

        val expanded = RoleHierarchyExpander.expand(held) { emptyList() }

        assertEquals(listOf(10L), expanded.map { it.id })
    }

    @Test
    fun `diamond shape dedupes shared ancestors`() {
        // 10→5→1、20→5：5 只出现一次
        val held = listOf(role(10, parent = 5), role(20, parent = 5))
        val loaded = mapOf(5L to role(5, parent = 1), 1L to role(1))

        val expanded = RoleHierarchyExpander.expand(held) { ids -> ids.mapNotNull { loaded[it] } }

        assertEquals(listOf(10L, 20L, 5L, 1L), expanded.map { it.id })
    }
}
