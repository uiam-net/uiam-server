package net.uiam.audit.job

import org.springframework.stereotype.Component
import net.uiam.job.job.JobDefinitionKind
import net.uiam.job.job.JobDefinitionSeed
import net.uiam.job.job.JobSeedContributor

/**
 * audit 域任务种子（cron 终值 = 旧 @Scheduled 注解的既定节奏，04:10 错峰保持）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component
class AuditJobSeedContributor : JobSeedContributor {

    override fun seeds(): List<JobDefinitionSeed> = listOf(
        JobDefinitionSeed(
            handlerName = "riskProfileRecalculationJobHandler",
            displayName = "成员风险画像重算",
            description = "每日游标全量重算风险画像（权限组合/高权限标签/离职窗口乘数），兜住 ROLE 主体权限变更的评分盲区",
            kind = JobDefinitionKind.CRON,
            cron = "0 10 4 * * ?",
            domainTag = "audit",
        ),
    )
}
