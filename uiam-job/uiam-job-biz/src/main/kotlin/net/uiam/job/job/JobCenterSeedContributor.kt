package net.uiam.job.job

import org.springframework.stereotype.Component

/**
 * job 域自留种子：执行日志归档任务（每日 05:00）。
 * 引导件（JobSeeder/Reconciler）住 uiam-server boot 模块，不进种子体系（自举不入场）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component
class JobCenterSeedContributor : JobSeedContributor {

    override fun seeds(): List<JobDefinitionSeed> = listOf(
        JobDefinitionSeed(
            handlerName = "jobExecutionLogArchiveJobHandler",
            displayName = "任务执行日志归档",
            description = "保留期外已结束的执行日志分批搬归档表（镜像 + 批次号），主表瘦身",
            kind = JobDefinitionKind.CRON,
            cron = "0 0 5 * * ?",
            triggerPolicy = JobTriggerPolicy.SCHEDULED,
            logPolicy = JobLogPolicy.ALL,
            domainTag = "job",
        ),
    )
}
