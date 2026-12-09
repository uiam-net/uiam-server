package net.uiam.core.config

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.LoggerContext
import org.slf4j.LoggerFactory
import org.springframework.boot.context.event.ApplicationReadyEvent
import org.springframework.context.ApplicationListener
import org.springframework.context.annotation.Configuration
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order

/**
 * 系统日志配置
 *
 * 在应用启动完成后，将 SystemLogAppender 注册到 Logback
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
@Configuration
@Order(Ordered.HIGHEST_PRECEDENCE)
class SystemLogConfig : ApplicationListener<ApplicationReadyEvent> {

    override fun onApplicationEvent(event: ApplicationReadyEvent) {
        try {
            // 获取 Logback 上下文
            val loggerContext = LoggerFactory.getILoggerFactory() as? LoggerContext
                ?: return

            // 获取根 Logger
            val rootLogger = loggerContext.getLogger(Logger.ROOT_LOGGER_NAME)

            // 获取我们的 SystemLogAppender Bean
            val systemLogAppender = event.applicationContext.getBean(SystemLogAppender::class.java)

            // 启动 Appender
            if (!systemLogAppender.isStarted) {
                systemLogAppender.start()
            }

            // 添加到根 Logger
            rootLogger.addAppender(systemLogAppender)

            // 也可以添加到特定包的 Logger
            // val uiamLogger = loggerContext.getLogger("net.uiam")
            // uiamLogger.addAppender(systemLogAppender)

            println("✅ SystemLogAppender 已注册到 Logback")
        } catch (e: Exception) {
            println("❌ 注册 SystemLogAppender 失败: ${e.message}")
            e.printStackTrace()
        }
    }
}
