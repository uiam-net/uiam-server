package net.uiam.core.bridge

import net.uiam.core.context.RequestContext

/**
 * 同步管线标记上下文（legacy ERP sidecar bridge）
 *
 * 同步管线批量落库托管对象时，必须绕过 [SourceManagedGuard][net.uiam.core.bridge.SourceManagedGuard]
 * 的只读锁。标记存放在 `RequestContext` 属性 [KEY_SYNC_SOURCE_ID] 上（线程级），
 * `withSource` 以 snapshot/restore 方式维护：block 退出（含异常）恢复旧值，绝不跨线程/跨请求泄漏。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
object BridgeSyncContext {

    /** RequestContext 属性键：当前同步管线正在服务的身份源内部 id。 */
    const val KEY_SYNC_SOURCE_ID = "bridgeSyncSourceId"

    /**
     * 当前线程是否处于同步管线内；在管线内返回正在服务的身份源内部 id，否则 null。
     */
    fun currentSourceId(): Long? {
        return RequestContext.getAttribute<Any>(KEY_SYNC_SOURCE_ID) as? Long
    }

    /**
     * 在同步源标记内执行 [block]，退出时恢复进入前的旧值（finally，异常路径同样恢复）。
     *
     * 嵌套调用安全：内层恢复到外层标记，最外层恢复到无标记。
     */
    inline fun <T> withSource(sourceId: Long, block: () -> T): T {
        val previous = RequestContext.getAttribute<Any>(KEY_SYNC_SOURCE_ID)
        RequestContext.setAttribute(KEY_SYNC_SOURCE_ID, sourceId)
        try {
            return block()
        } finally {
            RequestContext.setAttribute(KEY_SYNC_SOURCE_ID, previous)
        }
    }
}
