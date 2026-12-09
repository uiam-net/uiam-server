package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.scheduling.annotation.Async
import org.springframework.stereotype.Service
import net.uiam.authz.config.ApiUsageProperties
import net.uiam.authz.repository.ApiUsageRepository

/**
 * API 使用埋点服务（api-usage-tracking S2，只写不读）。
 *
 * 切面在请求线程提取 (tenantId, membershipId, method, uri) 后调用
 * [recordAsync]——上下文以参数显式传递（executor 线程无 ThreadLocal）。
 * 节流语义：每 (租户,成员,方法,模板路径) 在窗口内至多采 1 次（窗口自
 * 最近一次**放行**起算——被挡掉的调用不刷新窗口，last_used_at 保真）。
 * use_count 因此是采样命中计数，非精确调用数——休眠分析（90 天窗）足够。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
@Service
open class ApiUsageTrackingService(
    private val apiUsageRepository: ApiUsageRepository,
    private val properties: ApiUsageProperties
) {

    private val logger = LoggerFactory.getLogger(ApiUsageTrackingService::class.java)

    /** 节流表：key = "tenant:member:method:path" → 最近一次放行时间戳（毫秒） */
    private val lastAccepted = java.util.concurrent.ConcurrentHashMap<String, Long>()

    /** 节流表规模护栏：超限时清扫过期项，防长运行期无界增长 */
    private val maxThrottleEntries = 100_000

    /**
     * 异步记录一次使用采样（executor: apiUsageExecutor，队列满 Discard——可丢不可阻）。
     *
     * @param nowMillis 节流时钟（毫秒），可注入以便测试
     */
    @Async("apiUsageExecutor")
    open fun recordAsync(
        tenantId: Long,
        membershipId: Long,
        method: String,
        requestUri: String,
        nowMillis: Long = System.currentTimeMillis()
    ) {
        try {
            if (!properties.enabled) return
            if (properties.pathPrefixes.none { requestUri.startsWith(it) }) return
            val templatePath = ApiUsagePathNormalizer.normalize(requestUri)

            val key = "$tenantId:$membershipId:$method:$templatePath"
            val windowMs = properties.throttleSeconds * 1000
            if (lastAccepted.size > maxThrottleEntries) {
                val expiredBefore = nowMillis - windowMs
                lastAccepted.entries.removeIf { it.value < expiredBefore }
            }
            var accepted = true
            lastAccepted.compute(key) { _, last ->
                if (last != null && nowMillis - last < windowMs) {
                    accepted = false
                    last
                } else {
                    nowMillis
                }
            }
            if (!accepted) return

            apiUsageRepository.recordUsage(tenantId, membershipId, method, templatePath, java.time.LocalDateTime.now())
        } catch (e: Exception) {
            // 埋点失败绝不影响主流程，也无需告警（数据可丢语义）
            logger.debug("API 使用埋点记录失败: {}", e.message)
        }
    }
}
