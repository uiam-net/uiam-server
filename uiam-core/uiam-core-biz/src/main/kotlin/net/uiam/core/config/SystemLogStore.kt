package net.uiam.core.config

import org.springframework.stereotype.Component
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger

/**
 * 系统日志内存存储
 *
 * 收集应用运行时的日志，支持查询最近的日志记录
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
@Component
class SystemLogStore {

    /**
     * 日志条目
     */
    data class LogEntry(
        val timestamp: String,
        val level: String,
        val logger: String,
        val message: String,
        val thread: String? = null,
        val exception: String? = null,
        val mdc: Map<String, String>? = null
    )

    /**
     * 最大存储条数
     */
    private val maxEntries = 1000

    /**
     * 日志队列（线程安全）
     */
    private val logQueue = ConcurrentLinkedQueue<LogEntry>()

    /**
     * 当前条数计数器
     */
    private val counter = AtomicInteger(0)

    /**
     * 添加日志
     */
    fun addLog(entry: LogEntry) {
        logQueue.offer(entry)

        // 超过最大条数时移除最旧的
        if (logQueue.size > maxEntries) {
            logQueue.poll()
        } else {
            counter.incrementAndGet()
        }
    }

    /**
     * 获取所有日志
     */
    fun getLogs(): List<LogEntry> {
        return logQueue.toList().reversed() // 最新的在前
    }

    /**
     * 根据级别过滤
     */
    fun getLogsByLevel(level: String): List<LogEntry> {
        return logQueue.filter { it.level == level }.reversed()
    }

    /**
     * 根据关键字搜索
     */
    fun searchLogs(keyword: String): List<LogEntry> {
        return logQueue.filter {
            it.message.contains(keyword, ignoreCase = true) ||
                    it.logger.contains(keyword, ignoreCase = true) ||
                    it.exception?.contains(keyword, ignoreCase = true) == true
        }.reversed()
    }

    /**
     * 获取最近 N 条日志
     */
    fun getRecentLogs(tail: Int): List<LogEntry> {
        return logQueue.toList().takeLast(tail).reversed()
    }

    /**
     * 清空日志
     */
    fun clearLogs() {
        logQueue.clear()
        counter.set(0)
    }

    /**
     * 获取当前日志条数
     */
    fun getLogCount(): Int {
        return logQueue.size
    }
}
