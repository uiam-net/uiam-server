package net.uiam.audit.event

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.event.EventListener
import org.springframework.stereotype.Component
import net.uiam.authn.domain.event.AccountSecurityChangedEvent
import net.uiam.audit.service.impl.SecurityAlertServiceImpl
import net.uiam.core.repository.MembershipRepository
import java.time.OffsetDateTime
import java.util.concurrent.ConcurrentHashMap

/**
 * 账号异常检测监听器（account-anomaly S3）
 *
 * 监听账号安全敏感变更事件（P4/P11/P15 同款解耦：同步 @EventListener + runCatching，
 * 检测与告警失败绝不影响变更主流程），跑确定性规则，命中落 `account_anomaly` 告警——
 * 告警类型表的最后一个空位至此有生产写入方。
 *
 * 规则（全部确定性，按信号强度短路，每事件至多一条告警）：
 * 1. MFA 因子被移除（high，无冷却）：账号接管的直接信号（含 passkey），直落；
 * 2. 高频安全变更（high）：同成员 [BURST_WINDOW_HOURS] 滑窗内第 [BURST_THRESHOLD] 次
 *    安全变更 → 告警并清空窗口；
 * 3. 深夜安全变更（medium）：本地 22:00-06:00（P14/P15 同口径），同成员冷却
 *    [OFF_HOURS_COOLDOWN_MINUTES]。
 *
 * 已知边界（同 P15）：滑窗/冷却为进程内存态（多实例按实例独立、重启清零，漏报不误报方向）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Component
class AccountAnomalyDetectionListener(
    private val securityAlertService: SecurityAlertServiceImpl,
    private val membershipRepository: MembershipRepository,
    @Value("\${uiam.security.account-anomaly.enabled:true}")
    private val enabled: Boolean = true
) {

    private val logger = LoggerFactory.getLogger(AccountAnomalyDetectionListener::class.java)

    /** 高频安全变更滑窗：userId -> 事件时刻队列 */
    private val changeWindows = ConcurrentHashMap<Long, ArrayDeque<OffsetDateTime>>()

    /** 深夜变更冷却：userId -> 上次告警时刻 */
    private val offHoursCooldowns = ConcurrentHashMap<Long, OffsetDateTime>()

    @EventListener
    fun onAccountSecurityChanged(event: AccountSecurityChangedEvent) {
        if (!enabled) {
            return
        }
        runCatching {
            detect(event)
        }.onFailure {
            logger.warn("账号异常检测失败 changeType={} userId={} err={}", event.changeType, event.userId, it.message)
        }
    }

    private fun detect(event: AccountSecurityChangedEvent) {
        // 规则 1：MFA 因子被移除——接管的直接信号，直落不冷却
        if (event.changeType == "MFA_FACTOR_REMOVED") {
            record(
                event,
                severity = "high",
                detail = "MFA 因子被移除：userId=${event.userId}，因子=${event.detail ?: "未知"}，" +
                    "操作者=${event.operatorUsername ?: event.operatorId ?: "未知"}"
            )
            return
        }

        val userId = event.userId ?: return

        // 规则 2：高频安全变更（同成员滑窗计数），触发后清空窗口自然防重
        if (countAndTrimBurst(userId, event.occurredAt)) {
            record(
                event,
                severity = "high",
                detail = "高频安全变更：userId=$userId 在 ${BURST_WINDOW_HOURS} 小时内第 $BURST_THRESHOLD 次" +
                    "安全变更（${event.changeType}，窗口已重置）"
            )
            return
        }

        // 规则 3：深夜安全变更（22:00-06:00），同成员冷却
        if (isOffHours(event.occurredAt) && offHoursCooldownPassed(userId, event.occurredAt)) {
            offHoursCooldowns[userId] = event.occurredAt
            record(
                event,
                severity = "medium",
                detail = "深夜时段账号安全变更：${event.changeType}，userId=$userId，本地时段 22:00-06:00"
            )
        }
    }

    /** @return true=窗口内达到阈值（并把窗口清零） */
    private fun countAndTrimBurst(userId: Long, at: OffsetDateTime): Boolean {
        val windowStart = at.minusHours(BURST_WINDOW_HOURS)
        val deque = changeWindows.computeIfAbsent(userId) { ArrayDeque() }
        synchronized(deque) {
            deque.removeAll { it.isBefore(windowStart) }
            deque.addLast(at)
            if (deque.size >= BURST_THRESHOLD) {
                deque.clear()
                return true
            }
        }
        return false
    }

    private fun offHoursCooldownPassed(userId: Long, at: OffsetDateTime): Boolean {
        val last = offHoursCooldowns[userId] ?: return true
        return last.plusMinutes(OFF_HOURS_COOLDOWN_MINUTES).isBefore(at)
    }

    private fun isOffHours(at: OffsetDateTime): Boolean =
        at.hour >= OFF_HOURS_START || at.hour < OFF_HOURS_END

    /** 反查告警 username（事件侧不重复查库）；查不到用 user:{id} 兜底 */
    private fun resolveUsername(event: AccountSecurityChangedEvent): String? {
        event.username?.let { return it }
        val userId = event.userId ?: return null
        return membershipRepository.findMembershipsByIds(listOf(userId))
            .firstOrNull { it.id == userId && it.deletedAt == null }
            ?.username
            ?: "user:$userId"
    }

    private fun record(event: AccountSecurityChangedEvent, severity: String, detail: String) {
        securityAlertService.recordAccountAnomaly(
            username = resolveUsername(event),
            detail = detail,
            severity = severity,
            tenantId = event.tenantId
        )
        logger.info(
            "账号异常告警: changeType={}, userId={}, operatorId={}, severity={}",
            event.changeType, event.userId, event.operatorId, severity
        )
    }

    companion object {
        /** 深夜时段起点（含），与 P14/P15 口径一致 */
        const val OFF_HOURS_START = 22

        /** 深夜时段终点（不含） */
        const val OFF_HOURS_END = 6

        /** 高频安全变更滑窗（小时） */
        const val BURST_WINDOW_HOURS = 24L

        /** 高频安全变更阈值 */
        const val BURST_THRESHOLD = 3

        /** 深夜变更告警冷却（分钟） */
        const val OFF_HOURS_COOLDOWN_MINUTES = 60L
    }
}
