package net.uiam.core.bridge

import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation

/**
 * UIAM 侧实体变更事件（回写发件箱入队载荷）
 *
 * 由回写钩子在 UIAM 实体变更事务内投递；[subjectMembershipId] 仅在
 * [BridgeEntityType.ROLE_ASSIGNMENT] 事件上设置（绑定解析需要成员身份锚点）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class BridgeEntityChanged(
    val entityType: BridgeEntityType,
    val operation: BridgeWritebackOperation,
    val tenantId: Long,
    val spaceId: Long?,
    val internalId: Long,
    val payload: Map<String, Any?>,
    val subjectMembershipId: Long? = null,
)

/**
 * 回写钩子端口（legacy ERP sidecar bridge）
 *
 * UIAM 侧实体（org/user/role/permission/role_assignment）变更后，由实现方把事件写入
 * identity_source_writeback_outbox（pending），经 Sidecar 隧道幂等回写老 ERP。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
interface IBridgeWritebackHook {

    /**
     * 实体变更回调。同步上下文内应为 no-op（变更来自源端，无需回写）。
     */
    fun onEntityChanged(event: BridgeEntityChanged)
}
