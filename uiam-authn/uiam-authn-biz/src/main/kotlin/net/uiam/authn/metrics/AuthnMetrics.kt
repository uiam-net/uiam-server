package net.uiam.authn.metrics

import io.micrometer.core.instrument.MeterRegistry
import org.springframework.beans.factory.ObjectProvider
import org.springframework.stereotype.Component

/**
 * 认证侧指标埋点（integration-scenarios 081/082）
 *
 * 指标清单（Prometheus 抓取 /actuator/prometheus）：
 * - `uiam_login_requests_total{result}` — 登录成败（bad_credentials/success），
 *   埋点在 RedisLoginAttemptTracker：/v1/login 与 /oidc/token password grant 共用的收口点；
 * - `uiam_blacklist_hits_total{reason}` — 校验链黑名单命中（logout/admin_revoke/revoke）；
 * - `uiam_key_rotation_result{status}` — 每日密钥轮换任务结果（ok/failed）——
 *   082 的核心告警源（静默故障：轮换失败无人知晓）。
 *
 * MeterRegistry 缺失（无 actuator 的裁剪部署/单测）时全部空操作，业务零侵入。
 *
 * @author UIAM Team
 */
@Component
open class AuthnMetrics(registryProvider: ObjectProvider<MeterRegistry>) {

    private val registry: MeterRegistry? = registryProvider.ifAvailable

    fun loginFailure() {
        registry?.counter("uiam_login_requests_total", "result", "bad_credentials")?.increment()
    }

    fun loginSuccess() {
        registry?.counter("uiam_login_requests_total", "result", "success")?.increment()
    }

    fun blacklistHit(reason: String) {
        registry?.counter("uiam_blacklist_hits_total", "reason", reason)?.increment()
    }

    fun keyRotationResult(status: String) {
        registry?.counter("uiam_key_rotation_result", "status", status)?.increment()
    }
}
