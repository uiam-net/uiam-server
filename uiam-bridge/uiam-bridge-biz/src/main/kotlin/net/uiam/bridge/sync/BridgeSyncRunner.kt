package net.uiam.bridge.sync

import org.springframework.stereotype.Component
import org.springframework.transaction.PlatformTransactionManager
import org.springframework.transaction.support.TransactionTemplate
import net.uiam.core.bridge.BridgeSyncContext
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runWithTenantId
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.TenantRepository

/**
 * 同步管线事务运行器（legacy ERP sidecar bridge）
 *
 * [inSyncTransaction] 是批次落库的最小执行单元：每个条目 / 每次待回填引用修复各占一个
 * 独立事务（条目失败回滚自身，不影响同批其他条目）。事务内依次搭建三层上下文（全部以
 * snapshot/restore 方式退出恢复，不跨线程泄漏）：
 *
 * 1. `runWithTenantId(source.tenantId)` —— 租户谓词基线；
 * 2. 租户 code + 空间上下文（范式同 `TenantProvisioningService.withTenantContext`：
 *    进入前 [RequestContext.getSnapshot]，finally [RequestContext.restoreFrom]；
 *    spaceId 为 null 不发明空间，保持原值）；
 * 3. [BridgeSyncContext.withSource] —— 同步管线标记，放行 SourceManagedGuard 只读锁。
 *
 * @author UIAM Team
 */
@Component
open class BridgeSyncRunner(
    transactionManager: PlatformTransactionManager,
    private val tenantRepository: TenantRepository,
) {

    private val transactionTemplate = TransactionTemplate(transactionManager)

    /**
     * 在「独立事务 + 源租户/空间上下文 + 同步源标记」内执行 [block]。
     */
    open fun <T> inSyncTransaction(source: IdentitySourceEntity, block: () -> T): T {
        val tenantId = source.tenantId
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "身份源缺少租户上下文: ${source.uuid}")
        val sourceId = source.id
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "身份源内部ID缺失: ${source.uuid}")
        return transactionTemplate.execute {
            runWithTenantId(tenantId) {
                withSourceTenantContext(tenantId, source.spaceId) {
                    BridgeSyncContext.withSource(sourceId) {
                        block()
                    }
                }
            }
        } ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "同步事务未返回结果")
    }

    /** 租户 code + 空间上下文（snapshot/restore，范式同 TenantProvisioningService.withTenantContext）。 */
    private fun <T> withSourceTenantContext(tenantId: Long, spaceId: Long?, block: () -> T): T {
        val snapshot = RequestContext.getSnapshot()
        val tenantCode = tenantRepository.findTenantById(tenantId)?.code
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "身份源所属租户不存在: $tenantId")
        RequestContext.setTenant(tenantId, tenantCode)
        spaceId?.let { RequestContext.setSpaceId(it) }
        return try {
            block()
        } finally {
            RequestContext.restoreFrom(snapshot)
        }
    }
}
