package net.uiam.core.controller.system

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.slf4j.LoggerFactory
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.config.SystemLogStore
import net.uiam.core.controller.BaseController
import net.uiam.core.domain.resp.SystemLogResp
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll

/**
 * 系统日志 Controller
 *
 * 提供系统日志查询接口
 *
 * 路径前缀：/sysv1/system-logs
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
@Tag(name = "📋 系统日志", description = "查询应用运行时日志")
@RestController
@RequestMapping("/sysv1/system-logs")
class SystemLogController(
    private val systemLogStore: SystemLogStore
) : BaseController() {

    private val logger = LoggerFactory.getLogger(SystemLogController::class.java)

    /**
     * 获取系统日志
     *
     * GET /sysv1/system-logs?level=&keyword=&tail=100
     *
     * @param level 日志级别（DEBUG/INFO/WARN/ERROR）
     * @param keyword 关键字搜索
     * @param tail 最近 N 条（默认 100，最大 1000）
     * @return 日志列表
     */
    @Operation(summary = "查询系统日志", description = "获取应用运行时日志")
    @GetMapping
    fun getLogs(
        @RequestParam(required = false) level: String?,
        @RequestParam(required = false) keyword: String?,
        @RequestParam(required = false, defaultValue = "100") tail: Int?
    ): PageResult<SystemLogResp> {
        logger.debug("查询系统日志: level={}, keyword={}, tail={}", level, keyword, tail)

        val tailLimit = tail?.coerceIn(1, 1000) ?: 100

        val logs = when {
            !level.isNullOrBlank() && !keyword.isNullOrBlank() -> {
                // 同时按级别和关键字过滤
                systemLogStore.getLogsByLevel(level)
                    .filter {
                        it.message.contains(keyword, ignoreCase = true) ||
                        it.logger.contains(keyword, ignoreCase = true)
                    }
                    .take(tailLimit)
            }
            !level.isNullOrBlank() -> {
                // 只按级别过滤
                systemLogStore.getLogsByLevel(level).take(tailLimit)
            }
            !keyword.isNullOrBlank() -> {
                // 只按关键字搜索
                systemLogStore.searchLogs(keyword).take(tailLimit)
            }
            else -> {
                // 获取最近 N 条
                systemLogStore.getRecentLogs(tailLimit)
            }
        }

        logger.debug("查询到 {} 条日志", logs.size)
        return logs.map { it.toResp() }.toPageAll()
    }

    /**
     * 获取日志统计
     *
     * GET /sysv1/system-logs/stats
     *
     * @return 日志统计信息
     */
    @Operation(summary = "获取日志统计", description = "获取各级别日志数量统计")
    @GetMapping("/stats")
    fun getLogStats(): LogStatsResp {
        val allLogs = systemLogStore.getLogs()

        val stats = allLogs.groupBy { it.level }.mapValues { it.value.size }

        return LogStatsResp(
            total = allLogs.size,
            debug = stats["DEBUG"] ?: 0,
            info = stats["INFO"] ?: 0,
            warn = stats["WARN"] ?: 0,
            error = stats["ERROR"] ?: 0,
            trace = stats["TRACE"] ?: 0
        )
    }

    /**
     * 清空日志
     *
     * DELETE /sysv1/system-logs
     */
    @Operation(summary = "清空日志", description = "清空内存中的日志缓存")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping
    @RequiresPermission(value = ["system:log:clear"])
    fun clearLogs() {
        val beforeCount = systemLogStore.getLogCount()
        systemLogStore.clearLogs()
        val afterCount = systemLogStore.getLogCount()

        logger.info("已清空 {} 条日志", beforeCount)
    }
}

/**
 * 日志统计响应
 */
data class LogStatsResp(
    val total: Int,
    val debug: Int,
    val info: Int,
    val warn: Int,
    val error: Int,
    val trace: Int
)

/**
 * LogEntry（内部存储模型）→ SystemLogResp（对外契约）
 */
private fun SystemLogStore.LogEntry.toResp(): SystemLogResp = SystemLogResp(
    timestamp = timestamp,
    level = level,
    logger = logger,
    message = message,
    thread = thread,
    exception = exception,
    mdc = mdc
)
