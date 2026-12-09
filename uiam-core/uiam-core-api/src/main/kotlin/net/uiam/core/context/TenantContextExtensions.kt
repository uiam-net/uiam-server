@file:JvmName("TenantContextExtensions")

package net.uiam.core.context

import net.uiam.core.context.RequestContext.KEY_BYPASS_TENANT_FILTER

/**
 * 租户上下文执行块工具。
 *
 * 提供"在绕过租户隔离的上下文中执行一段代码"的语义化入口，保证 ThreadLocal
 * 在 [finally] 中恢复，避免跨请求泄漏。
 *
 * 适用场景：
 * - 系统初始化（`SystemInitService` 在 RequestContext 尚未建立时写入种子数据）
 * - 跨租户 backoffice（平台管理员查询所有租户）
 * - 数据迁移、回填脚本
 * - 内部维护任务
 *
 * **非目标场景**：业务代码处理普通租户请求时**禁止**使用这些函数绕过隔离。
 * 任何调用都应经过代码审查——VisitListener 在 LOG 模式下会记录 bypass 调用栈。
 *
 * @author UIAM Team
 * @since 1.0.0
 */

/**
 * 在"系统租户"上下文中执行 [block]，结束后恢复原 RequestContext 快照。
 *
 * 等价于：临时把 `tenantCode` 置为 `system`、`tenantId` 置为 [tenantId]，
 * 执行 [block]，最后无论是否抛异常都恢复原状。
 *
 * @param tenantId 系统租户的内部 ID（用于 `requireTenantId()` 调用）；
 *                 不传则保留原 tenantId（可能为 null，仅适用于不调用 requireTenantId 的代码）
 * @param block 要在系统上下文中执行的代码
 * @return [block] 的返回值
 */
inline fun <T> runAsSystem(tenantId: Long? = null, block: () -> T): T {
    val snapshot = RequestContext.getSnapshot()
    return try {
        RequestContext.setTenantCode(RequestContext.SYSTEM_TENANT_CODE)
        if (tenantId != null) {
            RequestContext.setTenantId(tenantId)
        }
        block()
    } finally {
        RequestContext.restoreFrom(snapshot)
    }
}

/**
 * 在"跳过租户过滤"标志下执行 [block]，结束后恢复原 RequestContext 快照。
 *
 * 与 [runAsSystem] 的区别：不改变 tenantCode/tenantId，只设置一个 bypass 标志，
 * 让 [TenantScopeVisitListener] 跳过 tenant 谓词检查。适用于"保持当前租户身份，
 * 但需要查询跨租户数据"的场景（如平台报表、全局搜索）。
 *
 * @param block 要在 bypass 状态下执行的代码
 * @return [block] 的返回值
 */
inline fun <T> runWithoutTenantFilter(block: () -> T): T {
    val snapshot = RequestContext.getSnapshot()
    return try {
        RequestContext.setAttribute(KEY_BYPASS_TENANT_FILTER, true)
        block()
    } finally {
        // 恢复原状：若原快照不含 bypass 标志，则移除；否则保留原值
        val hadFlag = snapshot.attributes[KEY_BYPASS_TENANT_FILTER] == true
        if (!hadFlag) {
            RequestContext.removeAttribute(KEY_BYPASS_TENANT_FILTER)
        }
        // restoreFrom 已经在 finally 末尾做了，这里不需要再调
        RequestContext.restoreFrom(snapshot)
    }
}

/**
 * 在"以指定租户为准"的上下文中执行 [block]，结束后恢复原 RequestContext 快照。
 *
 * 用于"调用点早于过滤器链建立租户上下文、但已知权威租户"的场景：
 * 典型如 JWT authorities 转换器——token 的 tenant_id claim 是唯一可信源，
 * 用它包裹角色加载查询可让租户谓词（andTenantScoped）真正生效，
 * 消除多租户用户的跨租户角色合并（integration-scenarios 065）。
 *
 * 与 [runAsSystem] 互斥使用：这里是普通租户上下文，不设 bypass 标志。
 */
inline fun <T> runWithTenantId(tenantId: Long, block: () -> T): T {
    val snapshot = RequestContext.getSnapshot()
    return try {
        RequestContext.setTenantId(tenantId)
        block()
    } finally {
        RequestContext.restoreFrom(snapshot)
    }
}
