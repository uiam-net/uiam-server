package net.uiam.authz.engine

import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test

/**
 * 动作通配匹配测试（多模型权限系统 Task 5）
 *
 * 语义：`*` 全匹配；尾部 `*` 字符前缀匹配（`doc:*` → 前缀 `doc:`）；
 * 其余精确匹配；大小写敏感。
 */
class ActionMatcherTest {

    @Test
    fun `exact match`() {
        assertTrue(ActionMatcher.matches("doc:read", "doc:read"))
        assertFalse(ActionMatcher.matches("doc:read", "doc:write"))
    }

    @Test
    fun `single star matches everything`() {
        assertTrue(ActionMatcher.matches("*", "doc:read"))
        assertTrue(ActionMatcher.matches("*", "anything"))
    }

    @Test
    fun `trailing star is character prefix match`() {
        assertTrue(ActionMatcher.matches("doc:*", "doc:read"))
        assertTrue(ActionMatcher.matches("doc:*", "doc:"))
        assertFalse(ActionMatcher.matches("doc:*", "document:read"))
        assertFalse(ActionMatcher.matches("doc:*", "doc"))
    }

    @Test
    fun `case sensitive`() {
        assertFalse(ActionMatcher.matches("DOC:read", "doc:read"))
    }
}
