package net.uiam.audit.config

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.scheduling.annotation.EnableAsync
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor
import org.springframework.context.annotation.EnableAspectJAutoProxy
import java.util.concurrent.Executor

/**
 * 审计模块配置
 *
 * @author UIAM Team
 */
@Configuration
@EnableAsync
@EnableAspectJAutoProxy(proxyTargetClass = true)
open class AuditConfig {

    /**
     * 审计日志异步执行器
     *
     * 使用独立的线程池处理审计日志写入，避免影响业务性能
     */
    @Bean("auditLogExecutor")
    open fun auditLogExecutor(): Executor {
        val executor = ThreadPoolTaskExecutor()
        executor.corePoolSize = 2
        executor.maxPoolSize = 10
        executor.queueCapacity = 1000
        executor.setThreadNamePrefix("audit-log-")
        executor.setRejectedExecutionHandler { runnable, _ ->
            // 队列满时直接在调用者线程执行，确保日志不丢失
            runnable.run()
        }
        executor.initialize()
        return executor
    }
}
