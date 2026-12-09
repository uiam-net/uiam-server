package net.uiam.core.config

import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.AppenderBase
import org.springframework.context.ApplicationContext
import org.springframework.context.ApplicationContextAware
import org.springframework.stereotype.Component

/**
 * 系统日志 Appender
 *
 * 将 Logback 日志写入内存存储，供系统日志页面查询
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
@Component
class SystemLogAppender : AppenderBase<ILoggingEvent>(), ApplicationContextAware {

    private var applicationContext: ApplicationContext? = null

    override fun setApplicationContext(context: ApplicationContext) {
        this.applicationContext = context
    }

    override fun start() {
        super.start()
        addInfo("SystemLogAppender 已启动")
    }

    override fun append(event: ILoggingEvent) {
        if (!isStarted) {
            return
        }

        try {
            // 从 Spring 容器获取 SystemLogStore
            val logStore = applicationContext?.getBean(SystemLogStore::class.java) ?: return

            // 格式化日志消息
            val formattedMessage = event.formattedMessage

            // 提取异常信息（简化版）
            val exceptionInfo = if (event.throwableProxy != null) {
                buildString {
                    append(event.throwableProxy.className)
                    append(": ")
                    append(event.throwableProxy.message)
                    // 简化异常处理，不使用 stackTraceElementProxyArray
                }
            } else {
                null
            }

            // 获取 MDC 属性
            val mdc = event.mdcPropertyMap?.ifEmpty { null }?.toMap()

            // 创建日志条目
            val logEntry = SystemLogStore.LogEntry(
                timestamp = java.time.Instant.ofEpochMilli(event.timeStamp)
                    .atZone(java.time.ZoneId.systemDefault())
                    .toLocalDateTime()
                    .format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS")),
                level = event.level.levelStr,
                logger = event.loggerName,
                message = formattedMessage,
                thread = event.threadName,
                exception = exceptionInfo,
                mdc = mdc
            )

            // 添加到存储
            logStore.addLog(logEntry)

        } catch (e: Exception) {
            // 防止日志记录失败影响正常业务
            addError("写入系统日志失败", e)
        }
    }
}
