package net.uiam.job.executionlog

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Component
import org.springframework.transaction.support.TransactionTemplate
import net.uiam.job.repository.JobExecutionLogRepository
import tech.zhenbei.unilibs.job.core.handler.JobHandler
import java.time.LocalDateTime

/**
 * 执行日志归档任务：保留期外已结束行分批搬 job_execution_logs_archive（镜像 + 批次号），
 * 备份表语义只进不删。
 *
 * - 保留期截止时间在应用侧计算后绑定传参（LocalDateTime.now().minusDays），
 *   完全避开 MySQL DATE_SUB / PG interval 的方言差异，双库天然兼容；
 * - 每批单事务：搬入行数 != 本批 id 数即抛异常整批回滚——备份表语义不容
 *   「删了主表却没备全」；
 * - uiam 单进程部署，Liquibase 先于调度执行，无需 基线的表在场探测
 *   （那是多进程部署排序的防御）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component("jobExecutionLogArchiveJobHandler")
open class JobExecutionLogArchiveJobHandler(
    private val executionLogRepository: JobExecutionLogRepository,
    private val transactionTemplate: TransactionTemplate,
    @Value("\${uiam.job.archive.retention-days:30}")
    private val retentionDays: Long = 30,
    @Value("\${uiam.job.archive.batch-size:5000}")
    private val batchSize: Int = 5000,
) : JobHandler {

    private val logger = LoggerFactory.getLogger(javaClass)

    override fun execute(param: String?): String {
        // param 可覆盖保留天数（手动触发定向归档用；解析失败回默认值）
        val retention = param?.trim()?.toLongOrNull() ?: retentionDays
        val cutoff = LocalDateTime.now().minusDays(retention)

        var batchNo = 0L
        var archivedTotal = 0
        while (true) {
            val ids = executionLogRepository.findArchivableIds(cutoff, batchSize)
            if (ids.isEmpty()) {
                break
            }
            batchNo++
            val archived = transactionTemplate.execute {
                val inserted = executionLogRepository.archiveBatch(ids, batchNo, LocalDateTime.now())
                check(inserted == ids.size) {
                    "归档搬入行数（$inserted）与本批 id 数（${ids.size}）不符，整批回滚"
                }
                executionLogRepository.deleteByIds(ids)
            } ?: 0
            archivedTotal += ids.size
            logger.info(
                "[JobExecutionLogArchive] 批次 {} 归档 {} 行（retention={}d）",
                batchNo, ids.size, retention
            )
            if (ids.size < batchSize) {
                break // 最后一批
            }
        }
        return "archived=$archivedTotal batches=$batchNo retention=${retention}d"
    }
}
