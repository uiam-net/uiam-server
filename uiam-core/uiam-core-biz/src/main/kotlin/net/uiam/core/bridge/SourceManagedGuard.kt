package net.uiam.core.bridge

import org.springframework.stereotype.Service
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceBindingRepository

/**
 * 源端托管只读锁实现（legacy ERP sidecar bridge）
 *
 * `erp_master` 身份源托管的 UIAM 对象对管理面写操作只读：任一对象存在
 * `managed_by_source = true` 绑定即拒绝（problem code `source_managed_readonly`，409）。
 *
 * 三条短路（放行）：
 * 1. [BridgeSyncContext.currentSourceId] 非空 —— 同步管线自身在写托管对象；
 * 2. [internalIds] 为空 —— 无可保护对象；
 * 3. [RequestContext.getTenantId] 为空 —— 系统任务路径（守护/迁移）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Service
open class SourceManagedGuard(
    private val bindingRepository: IdentitySourceBindingRepository,
) : ISourceManagedGuard {

    override fun assertWritable(entityType: BridgeEntityType, internalIds: Collection<Long>) {
        if (BridgeSyncContext.currentSourceId() != null) return
        if (internalIds.isEmpty()) return
        val tenantId = RequestContext.getTenantId() ?: return
        val managed = bindingRepository.findManagedInternalIds(tenantId, entityType, internalIds)
        throwError(
            should = managed.isNotEmpty(),
            errorCode = ErrorCodeEnum.SOURCE_MANAGED_READONLY,
            "该对象由身份源托管，当前阶段只读",
        )
    }

    override fun sourceManagedInternalIds(entityType: BridgeEntityType, internalIds: Collection<Long>): Set<Long> {
        val tenantId = RequestContext.getTenantId() ?: return emptySet()
        return bindingRepository.findManagedInternalIds(tenantId, entityType, internalIds)
    }
}
