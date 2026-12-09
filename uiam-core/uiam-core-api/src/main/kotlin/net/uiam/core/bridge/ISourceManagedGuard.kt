package net.uiam.core.bridge

import net.uiam.core.domain.enums.bridge.BridgeEntityType

/**
 * 源端托管只读锁端口（legacy ERP sidecar bridge）
 *
 * `erp_master`（主权在源端）身份源托管的 UIAM 对象在当前阶段只读：管理面写操作在落库前
 * 必须经本守卫校验；同步管线自身通过 [BridgeSyncContext.withSource] 绕过。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
interface ISourceManagedGuard {

    /**
     * 断言 [internalIds] 指向的对象均可写；任一对象被源端托管则抛业务异常
     * （problem code `source_managed_readonly`，409）。
     *
     * 三条短路：同步上下文内直接放行；[internalIds] 为空直接放行；无租户上下文直接放行。
     */
    fun assertWritable(entityType: BridgeEntityType, internalIds: Collection<Long>)

    /**
     * 返回 [internalIds] 中被源端托管的对象内部 id 子集（供调用方做只读投影/过滤）。
     * 无租户上下文时返回空集。
     */
    fun sourceManagedInternalIds(entityType: BridgeEntityType, internalIds: Collection<Long>): Set<Long>
}
