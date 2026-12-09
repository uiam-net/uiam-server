package net.uiam.audit.event

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.event.EventListener
import org.springframework.stereotype.Component
import net.uiam.audit.service.impl.ToxicPermissionCombinationService
import net.uiam.authz.domain.event.PrivilegeChangedEvent

/**
 * 危险权限组合检测监听器（employee-risk-profiling P16）。
 *
 * P11/P15 同款解耦：同步 @EventListener + runCatching，检测失败绝不影响
 * 赋权主流程。USER 主体的角色/权限变更后全量重算该成员的权限组合与
 * 高权限标签（命中落 toxic_permission_combination 告警，见
 * [ToxicPermissionCombinationService]）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Component
class ToxicPermissionCombinationListener(
    private val toxicPermissionCombinationService: ToxicPermissionCombinationService,
    @Value("\${uiam.security.risk-profiling.enabled:true}")
    private val enabled: Boolean = true
) {

    private val logger = LoggerFactory.getLogger(ToxicPermissionCombinationListener::class.java)

    @EventListener
    fun onPrivilegeChanged(event: PrivilegeChangedEvent) {
        if (!enabled) {
            return
        }
        // 仅 USER 主体（成员）需要挂个人标签；ROLE 主体的权限变更影响面是全部持有者，
        // 由画像详情 recalculate / 定期重算兜底（P16 范围外）
        if (event.targetType != "USER") {
            return
        }
        val tenantId = event.tenantId ?: return
        runCatching {
            toxicPermissionCombinationService.evaluateMembership(
                tenantId = tenantId,
                membershipId = event.targetId,
                username = event.targetUsername
            )
        }.onFailure {
            logger.warn(
                "危险权限组合检测失败 changeType={} targetId={} err={}",
                event.changeType, event.targetId, it.message
            )
        }
    }
}
