package net.uiam.audit.event

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.event.EventListener
import org.springframework.stereotype.Component
import net.uiam.audit.service.impl.SecurityAlertServiceImpl
import net.uiam.authz.domain.event.PrivilegeChangedEvent
import java.time.OffsetDateTime
import java.util.concurrent.ConcurrentHashMap

/**
 * 特权变更异常检测监听器（privilege-anomaly P15）
 *
 * 监听特权变更事件（P4/P11 同款解耦：同步 @EventListener + runCatching，
 * 检测与告警失败绝不影响赋权主流程），跑确定性规则，命中落
 * `privilege_escalation` 告警——该告警类型建表起即声明，本 listener 是首个生产写入方，
 * 使 AI 安全摘要（P5）/告警调查（P6）有特权类告警可聚合与解读。
 *
 * 规则（全部确定性，只看 GRANT_*；按信号强度短路，每事件至多一条告警）：
 * 1. 自授权（high，无冷却）：操作者与目标为同一 USER；
 * 2. 高频授权（high）：同操作者在 [BURST_WINDOW_MINUTES] 滑窗内第 [BURST_THRESHOLD] 次
 *    GRANT → 告警并清空窗口（自然防重）；
 * 3. 深夜授权（medium）：本地 22:00-06:00 的 GRANT，同操作者冷却
 *    [OFF_HOURS_COOLDOWN_MINUTES]（与 P14 深夜口径一致）。
 *
 * 已知边界：滑窗/冷却状态为进程内存态（多实例按实例独立，重启清零，漏报不误报方向）；
 * 事件流无历史表可做 DB 基线，与 P11 的差异即在于此。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Component
class PrivilegeEscalationDetectionListener(
    private val securityAlertService: SecurityAlertServiceImpl,
    @Value("\${uiam.security.privilege-anomaly.enabled:true}")
    private val enabled: Boolean = true
) {

    private val logger = LoggerFactory.getLogger(PrivilegeEscalationDetectionListener::class.java)

    /** 高频授权滑窗：operatorId -> 事件时刻队列 */
    private val grantWindows = ConcurrentHashMap<Long, ArrayDeque<OffsetDateTime>>()

    /** 深夜授权冷却：operatorId -> 上次告警时刻 */
    private val offHoursCooldowns = ConcurrentHashMap<Long, OffsetDateTime>()

    @EventListener
    fun onPrivilegeChanged(event: PrivilegeChangedEvent) {
        if (!enabled) {
            return
        }
        runCatching {
            detect(event)
        }.onFailure {
            logger.warn("特权变更异常检测失败 changeType={} targetId={} err={}", event.changeType, event.targetId, it.message)
        }
    }

    private fun detect(event: PrivilegeChangedEvent) {
        if (!event.changeType.startsWith("GRANT")) {
            return
        }

        // 规则 1：自授权（操作者 == 目标 USER），高信号稀有事件，直落不冷却
        if (event.targetType == "USER" && event.operatorId != null && event.operatorId == event.targetId) {
            record(
                event,
                severity = "high",
                detail = "自授权：操作者与目标为同一用户（id=${event.operatorId}），" +
                    "变更 ${event.changeType}（roleId=${event.roleId}，role=${event.roleCode ?: "未知"}）"
            )
            return
        }

        // 规则 2：高频授权（同操作者滑窗计数），触发后清空窗口自然防重
        val operatorId = event.operatorId
        if (operatorId != null && countAndTrimBurst(operatorId, event.occurredAt)) {
            record(
                event,
                severity = "high",
                detail = "高频授权：操作者 id=$operatorId 在 ${BURST_WINDOW_MINUTES} 分钟内触发 " +
                    "$BURST_THRESHOLD 次授权变更（窗口已重置）"
            )
            return
        }

        // 规则 3：深夜授权（22:00-06:00），同操作者冷却
        if (operatorId != null && isOffHours(event.occurredAt) && offHoursCooldownPassed(operatorId, event.occurredAt)) {
            offHoursCooldowns[operatorId] = event.occurredAt
            record(
                event,
                severity = "medium",
                detail = "深夜时段授权变更：${event.changeType}，操作者 id=$operatorId，" +
                    "目标 ${event.targetType}（id=${event.targetId}，用户名=${event.targetUsername ?: "未知"}），" +
                    "本地时段 22:00-06:00"
            )
        }
    }

    /** @return true=窗口内达到阈值（并把窗口清零） */
    private fun countAndTrimBurst(operatorId: Long, at: OffsetDateTime): Boolean {
        val windowStart = at.minusMinutes(BURST_WINDOW_MINUTES)
        val deque = grantWindows.computeIfAbsent(operatorId) { ArrayDeque() }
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

    private fun offHoursCooldownPassed(operatorId: Long, at: OffsetDateTime): Boolean {
        val last = offHoursCooldowns[operatorId] ?: return true
        return last.plusMinutes(OFF_HOURS_COOLDOWN_MINUTES).isBefore(at)
    }

    private fun isOffHours(at: OffsetDateTime): Boolean =
        at.hour >= OFF_HOURS_START || at.hour < OFF_HOURS_END

    private fun record(event: PrivilegeChangedEvent, severity: String, detail: String) {
        securityAlertService.recordPrivilegeEscalation(
            username = event.targetUsername,
            detail = detail,
            severity = severity,
            tenantId = event.tenantId
        )
        logger.info(
            "特权变更异常告警: changeType={}, operatorId={}, target={}/{}, severity={}",
            event.changeType, event.operatorId, event.targetType, event.targetId, severity
        )
    }

    companion object {
        /** 深夜时段起点（含），与 P14 口径一致 */
        const val OFF_HOURS_START = 22

        /** 深夜时段终点（不含） */
        const val OFF_HOURS_END = 6

        /** 高频授权滑窗（分钟） */
        const val BURST_WINDOW_MINUTES = 10L

        /** 高频授权阈值 */
        const val BURST_THRESHOLD = 5

        /** 深夜授权告警冷却（分钟） */
        const val OFF_HOURS_COOLDOWN_MINUTES = 60L
    }
}
