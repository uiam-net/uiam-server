package net.uiam.authz.aspect

import org.aspectj.lang.ProceedingJoinPoint
import org.aspectj.lang.annotation.Around
import org.aspectj.lang.annotation.Aspect
import org.slf4j.LoggerFactory
import org.springframework.core.annotation.Order
import org.springframework.stereotype.Component
import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import net.uiam.authz.service.impl.ApiUsageTrackingService
import net.uiam.core.context.RequestContext

/**
 * API 使用埋点切面（api-usage-tracking S2，观察型）。
 *
 * 拦截全部 Controller 方法（含 GET——使用信号主要在读流量，与审计切面
 * 跳过查询的取向相反），仅在调用成功后提交异步采样；不改变任何放行
 * 行为。上下文（tenantId/membershipId）在请求线程提取后以参数传给
 * executor 线程（无 ThreadLocal）。
 *
 * @Order(80)：先于审计兜底切面（@Order(90)）执行，本切面自身零阻塞——
 * 异步分发之外的请求线程成本只有一次上下文读取与方法调用。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
@Aspect
@Component
@Order(80)
open class ApiUsageTrackingAspect(
    private val trackingService: ApiUsageTrackingService
) {

    private val logger = LoggerFactory.getLogger(ApiUsageTrackingAspect::class.java)

    @Around("@within(org.springframework.web.bind.annotation.RestController) || @within(org.springframework.stereotype.Controller)")
    open fun trackApiUsage(joinPoint: ProceedingJoinPoint): Any? {
        val result = joinPoint.proceed()
        try {
            recordIfPossible()
        } catch (e: Exception) {
            logger.debug("API 使用埋点分发失败: {}", e.message)
        }
        return result
    }

    /** 仅成功调用记录；无租户/成员上下文（匿名、系统任务）不采 */
    private fun recordIfPossible() {
        val tenantId = RequestContext.getTenantId() ?: return
        val membershipId = RequestContext.getUserId() ?: return
        val attributes = RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes ?: return
        val request = attributes.request
        trackingService.recordAsync(
            tenantId = tenantId,
            membershipId = membershipId,
            method = request.method.uppercase(),
            requestUri = request.requestURI
        )
    }
}
