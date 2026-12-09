package net.uiam.job.alert

import io.micrometer.core.instrument.MeterRegistry
import io.micrometer.core.instrument.Tag
import io.micrometer.core.instrument.Tags
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Service
import java.util.concurrent.ConcurrentHashMap

/**
 * 默认失败告警实现：结构化 ERROR 日志（保底通道，供日志采集侧直接建告警规则）
 * + Micrometer 计数器（uiam.job.execution.failure，Prometheus 规则消费）。
 *
 * 与基线的差异（设计记录）：uiam 无站内信域，告警通道收敛为日志 + 指标双出口。
 * 同 handler 5 分钟窗口去抖（键回落：handlerName > kind）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Service
open class DefaultJobFailureAlertService(
    private val meterRegistryProvider: ObjectProvider<MeterRegistry>,
    @Value("\${uiam.job.alerts.enabled:true}")
    private val enabled: Boolean = true,
) : JobFailureAlertPort {

    private val logger = LoggerFactory.getLogger(javaClass)

    private val lastAlertAtByKey = ConcurrentHashMap<String, Long>()

    override fun onJobFailed(alert: JobFailureAlert) {
        // 告警是旁路：任何异常自吞，不得打断执行日志/实例终态写路径
        try {
            if (!enabled) {
                return
            }
            val key = debounceKey(alert)
            if (!passDebounceWindow(key)) {
                return
            }
            logger.error(
                "[JOB-FAILURE] handler={} kind={} instance={} tenant={} message={}",
                alert.handlerName, alert.kind, alert.instanceUuid, alert.tenantId, alert.message
            )
            meterRegistryProvider.ifAvailable?.counter(
                METRIC_NAME,
                Tags.of(Tag.of("handler_name", alert.handlerName ?: "unknown")),
            )?.increment()
        } catch (e: Exception) {
            logger.warn("[JobFailureAlert] 告警投递异常（已吞并）", e)
        }
    }

    /** 5 分钟窗口内同键至多一条（compute 原子判窗，并发失败同窗只放一条） */
    private fun passDebounceWindow(key: String): Boolean {
        val now = System.currentTimeMillis()
        val last = lastAlertAtByKey.compute(key) { _, prev ->
            if (prev == null || now - prev >= DEBOUNCE_WINDOW_MS) now else prev
        }
        return last == now
    }

    private fun debounceKey(alert: JobFailureAlert): String =
        alert.handlerName ?: alert.kind ?: "unknown"

    private companion object {
        const val METRIC_NAME = "uiam.job.execution.failure"
        const val DEBOUNCE_WINDOW_MS = 5 * 60 * 1000L
    }
}
