package net.uiam.authz.engine

/**
 * 动作通配匹配器（ABAC 策略与 ACL 条目共用）
 *
 * 语义：
 * - `*`：全匹配；
 * - 尾部 `*`：字符前缀匹配（`doc:*` → 前缀 `doc:`，故 `document:read` 不命中）；
 * - 其余：精确匹配；大小写敏感。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
object ActionMatcher {

    private const val WILDCARD_ALL = "*"

    /**
     * 判断策略/条目的 action 模式是否命中请求动作
     */
    fun matches(pattern: String, action: String): Boolean = when {
        pattern == WILDCARD_ALL -> true
        pattern.endsWith(WILDCARD_ALL) -> action.startsWith(pattern.removeSuffix(WILDCARD_ALL))
        else -> pattern == action
    }
}
