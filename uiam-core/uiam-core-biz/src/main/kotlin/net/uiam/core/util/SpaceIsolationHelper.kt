package net.uiam.core.util

/**
 * Space 数据隔离辅助工具
 *
 * 通过 ThreadLocal 控制当前线程的 Space 隔离状态。
 * 用于在特定代码块中临时关闭 Space 级数据隔离。
 *
 * 使用方式：
 * ```kotlin
 * SpaceIsolationHelper.withoutIsolation {
 *     // 此块内的查询不会自动注入 space_id 条件
 *     userMapper.selectAll()
 * }
 * ```
 *
 * @author UIAM Team
 */
object SpaceIsolationHelper {

    /**
     * 使用计数器实现嵌套安全的隔离控制
     * null 或 0 表示隔离启用，> 0 表示隔离被禁用（支持嵌套）
     */
    private val threadLocal = ThreadLocal<Int>()

    /**
     * 临时禁用 Space 隔离
     */
    fun disable() {
        val current = threadLocal.get() ?: 0
        threadLocal.set(current + 1)
    }

    /**
     * 恢复 Space 隔离（递减计数器，归零时清理 ThreadLocal）
     */
    fun enable() {
        val current = threadLocal.get() ?: 0
        if (current <= 1) {
            threadLocal.remove()
        } else {
            threadLocal.set(current - 1)
        }
    }

    /**
     * 检查 Space 隔离是否启用
     *
     * @return true 表示隔离启用（默认），false 表示隔离已禁用
     */
    fun isEnabled(): Boolean = (threadLocal.get() ?: 0) == 0

    /**
     * 在不隔离的上下文中执行代码块
     *
     * 支持嵌套调用：内层 withoutIsolation 完成后会正确恢复外层状态。
     * 执行完毕后自动恢复隔离状态。
     *
     * @param block 需要在无隔离环境下执行的代码
     * @return 代码块的返回值
     */
    fun <T> withoutIsolation(block: () -> T): T {
        disable()
        try {
            return block()
        } finally {
            enable()
        }
    }
}
