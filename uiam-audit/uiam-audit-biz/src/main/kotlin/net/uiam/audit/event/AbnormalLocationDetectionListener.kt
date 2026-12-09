package net.uiam.audit.event

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.event.EventListener
import org.springframework.stereotype.Component
import net.uiam.authn.domain.event.LoginSucceededEvent
import net.uiam.authn.security.LoginLocationResolver
import net.uiam.audit.service.impl.SecurityAlertServiceImpl
import net.uiam.authn.service.ILoginAttemptService

/**
 * 登录位置异常检测监听器（login-anomaly P11）
 *
 * 监听账密登录成功事件，做确定性的新 IP / 异地首次登录检测，命中落
 * `abnormal_location` 告警（P4 同款解耦：同步 @EventListener + runCatching，
 * 检测与告警失败绝不影响登录主流程）。
 *
 * 检测规则（全部确定性）：
 * - 基线 = 该登录标识最近 [BASELINE_LIMIT] 条**成功**登录记录（同租户）的去重 IP 集合；
 * - 无成功基线（新用户首次使用）不告警；
 * - 当前 IP 在基线内不告警；
 * - 当前 IP 首次出现 → 告警；若位置解析器给出位置且与基线位置（同表派生，
 *   当前版本为 null）不同，detail 追加位置对比。
 *
 * 位置来自可插拔 [LoginLocationResolver]（默认 Noop 恒返 null——GeoIP 数据源
 * 选型是独立产品决策）；接入离线 IP 库后自动升级为位置级异地检测。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Component
class AbnormalLocationDetectionListener(
    private val securityAlertService: SecurityAlertServiceImpl,
    private val loginAttemptService: ILoginAttemptService,
    private val loginLocationResolver: LoginLocationResolver,
    @Value("\${uiam.security.login-anomaly.enabled:true}")
    private val enabled: Boolean = true
) {

    private val logger = LoggerFactory.getLogger(AbnormalLocationDetectionListener::class.java)

    @EventListener
    fun onLoginSucceeded(event: LoginSucceededEvent) {
        if (!enabled) {
            return
        }
        runCatching {
            detect(event)
        }.onFailure {
            logger.warn("登录位置异常检测失败 identifier={} err={}", event.identifier, it.message)
        }
    }

    private fun detect(event: LoginSucceededEvent) {
        // 基线：最近 N 条成功登录（同租户），排除本次
        val baseline = loginAttemptService.listRecentByUsername(event.identifier, BASELINE_LIMIT + 1)
            .asSequence()
            .filter { it.success }
            .filter { event.tenantId == null || it.tenantId == event.tenantId }
            .filter { it.attemptTime.isBefore(event.occurredAt) }
            .take(BASELINE_LIMIT)
            .toList()

        if (baseline.isEmpty()) {
            return
        }

        val baselineIps = baseline.mapNotNull { it.ipAddress }.toSet()
        val currentIp = event.clientIp
        if (currentIp == null || currentIp in baselineIps) {
            return
        }

        val currentLocation = loginLocationResolver.resolveLocation(currentIp)
        val baselineLocations = baseline.mapNotNull { summary ->
            loginLocationResolver.resolveLocation(summary.ipAddress)
        }.toSet()
        val locationChanged = currentLocation != null && baselineLocations.isNotEmpty() && currentLocation !in baselineLocations

        val detail = buildString {
            append("新 IP 首次登录：${currentIp}（基线 ${baseline.size} 次成功登录 / ${baselineIps.size} 个常用 IP）")
            if (currentLocation != null) {
                append("，当前位置：$currentLocation")
            }
            if (locationChanged) {
                append("，与常用登录位置不一致（异地登录嫌疑）")
            }
        }

        securityAlertService.recordAbnormalLocation(
            identityId = event.identityId ?: 0L,
            username = event.username ?: event.identifier,
            clientIp = currentIp,
            location = currentLocation,
            userAgent = event.userAgent,
            detail = detail,
            tenantId = event.tenantId
        )
        logger.info(
            "登录位置异常告警: identifier={}, tenantId={}, ip={}, location={}",
            event.identifier, event.tenantId, currentIp, currentLocation
        )
    }

    companion object {
        /** 基线窗口：最近 N 条成功登录 */
        const val BASELINE_LIMIT = 50
    }
}
