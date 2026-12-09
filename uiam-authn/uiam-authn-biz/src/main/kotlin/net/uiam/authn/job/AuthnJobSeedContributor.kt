package net.uiam.authn.job

import org.springframework.stereotype.Component
import net.uiam.job.job.JobDefinitionKind
import net.uiam.job.job.JobDefinitionSeed
import net.uiam.job.job.JobSeedContributor

/**
 * authn 域任务种子（cron 终值 = 旧 @Scheduled 注解的既定节奏，错峰编排保持等价：
 * 02:00 密钥轮换 / :20 每小时密钥归档 / 03:20 设备清理 / 03:40 OAuth2 授权清理）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component
class AuthnJobSeedContributor : JobSeedContributor {

    override fun seeds(): List<JobDefinitionSeed> = listOf(
        JobDefinitionSeed(
            handlerName = "applicationKeyRotationJobHandler",
            displayName = "应用密钥被动轮换",
            description = "扫描启用应用的密钥到期检查与被动轮换（fail-closed：新 key 自检不过不碰旧 key）",
            kind = JobDefinitionKind.CRON,
            cron = "0 0 2 * * ?",
            domainTag = "authn",
        ),
        JobDefinitionSeed(
            handlerName = "applicationSecretExpireJobHandler",
            displayName = "GRACE 密钥到期归档",
            description = "GRACE 状态客户端密钥到期后归档为 EXPIRED（读侧已拒绝，此处做状态归档）",
            kind = JobDefinitionKind.CRON,
            cron = "0 20 * * * ?",
            domainTag = "authn",
            logPolicy = net.uiam.job.job.JobLogPolicy.FAILURES_ONLY,
        ),
        JobDefinitionSeed(
            handlerName = "deviceSessionCleanupJobHandler",
            displayName = "空闲设备会话清理",
            description = "last_active_at 超过保留天数（默认 180 天）的未吊销设备批量置 revoked；param 可覆盖天数",
            kind = JobDefinitionKind.CRON,
            cron = "0 20 3 * * ?",
            domainTag = "authn",
        ),
        JobDefinitionSeed(
            handlerName = "oauth2AuthorizationCleanupJobHandler",
            displayName = "过期 OAuth2 授权清理",
            description = "全部令牌过期满 7 天的授权记录分批删除（保留窗口供审计/introspection 溯源）",
            kind = JobDefinitionKind.CRON,
            cron = "0 40 3 * * ?",
            domainTag = "authn",
        ),
    )
}
