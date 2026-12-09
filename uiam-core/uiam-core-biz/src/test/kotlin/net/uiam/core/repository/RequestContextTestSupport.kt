package net.uiam.core.repository

import net.uiam.core.context.RequestContext

/**
 * 测试用 [RequestContext] ThreadLocal 助手：在 block 内设置租户/空间上下文，
 * 退出时无条件清理，避免泄漏到后续测试用例。
 *
 * 供 core-biz 仓储单测复用（MockConnection 模式下模拟请求线程上下文）。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
object RequestContextTestSupport {

    /**
     * 在租户 + 空间上下文中执行 [block]，finally 中清理 ThreadLocal。
     */
    fun <T> withTenantSpace(tenantId: Long, spaceId: Long, block: () -> T): T {
        RequestContext.clear()
        try {
            RequestContext.setTenant(tenantId, "test-tenant")
            RequestContext.setSpaceId(spaceId)
            return block()
        } finally {
            RequestContext.clear()
        }
    }

    /**
     * 在仅租户上下文中执行 [block]，finally 中清理 ThreadLocal。
     */
    fun <T> withTenant(tenantId: Long, block: () -> T): T {
        RequestContext.clear()
        try {
            RequestContext.setTenant(tenantId, "test-tenant")
            return block()
        } finally {
            RequestContext.clear()
        }
    }
}
