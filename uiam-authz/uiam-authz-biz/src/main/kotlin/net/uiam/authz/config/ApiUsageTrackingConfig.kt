package net.uiam.authz.config

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor
import java.util.concurrent.Executor
import java.util.concurrent.ThreadPoolExecutor

/**
 * API 使用埋点执行器（api-usage-tracking S2）。
 *
 * 与审计执行器（auditLogExecutor，CallerRuns）的差别是刻意的：埋点数据
 * 属"可丢不可阻"——队列满直接 Discard，绝不在请求线程兜底执行；
 * 丢采样只影响统计粒度，阻塞请求线程才是事故。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
@Configuration
open class ApiUsageTrackingConfig {

    @Bean("apiUsageExecutor")
    open fun apiUsageExecutor(): Executor {
        val executor = ThreadPoolTaskExecutor()
        executor.corePoolSize = 1
        executor.maxPoolSize = 4
        executor.queueCapacity = 500
        executor.setThreadNamePrefix("api-usage-")
        executor.setRejectedExecutionHandler(ThreadPoolExecutor.DiscardPolicy())
        executor.initialize()
        return executor
    }
}
