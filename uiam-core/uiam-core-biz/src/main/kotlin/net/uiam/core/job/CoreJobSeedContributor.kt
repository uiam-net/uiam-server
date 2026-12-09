package net.uiam.core.job

import org.springframework.stereotype.Component
import net.uiam.job.job.JobDefinitionKind
import net.uiam.job.job.JobDefinitionSeed
import net.uiam.job.job.JobSeedContributor

/**
 * core 域任务种子（cron 终值 = 旧 @Scheduled 注解的既定节奏）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component
class CoreJobSeedContributor : JobSeedContributor {

    override fun seeds(): List<JobDefinitionSeed> = listOf(
        JobDefinitionSeed(
            handlerName = "tenantExpirationJobHandler",
            displayName = "租户到期自动停用",
            description = "扫描 expire_time 已过仍启用的租户执行自动停用（四通道 60s 内断流；系统租户天然豁免）",
            kind = JobDefinitionKind.CRON,
            cron = "0 5 * * * ?",
            domainTag = "tenant",
        ),
        JobDefinitionSeed(
            handlerName = "externalMemberExpirationJobHandler",
            displayName = "外包人员到期禁用",
            description = "外包人员合同到期自动禁用成员资格",
            kind = JobDefinitionKind.CRON,
            cron = "0 0 2 * * ?",
            domainTag = "tenant",
        ),
    )
}
