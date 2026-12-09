package net.uiam.authn.job

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import net.uiam.authn.service.impl.ApplicationKeyRotationService
import net.uiam.authn.service.impl.ApplicationSecretService
import net.uiam.authn.service.impl.OAuth2AuthorizationCleanupJob
import tech.zhenbei.unilibs.job.core.handler.JobHandler
import java.time.LocalDateTime

/**
 * 应用密钥被动轮换任务（原 @Scheduled 入口迁任务中心，cron/启停/手动触发归 console）。
 *
 * 安全等级最高的任务：委托 [ApplicationKeyRotationService.rotateApplicationKeys]
 * （088 事故后 fail-closed 设计——新 key 自检不过不碰旧 key）；手动轮换 API
 * rotateNow 不受影响。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component("applicationKeyRotationJobHandler")
class ApplicationKeyRotationJobHandler(
    private val applicationKeyRotationService: ApplicationKeyRotationService
) : JobHandler {

    private val logger = LoggerFactory.getLogger(javaClass)

    override fun execute(param: String?): String? {
        logger.info("[ApplicationKeyRotation] 开始应用密钥轮换检查...")
        applicationKeyRotationService.rotateApplicationKeys()
        return "ok"
    }
}

/**
 * GRACE 密钥到期归档任务（原 @Scheduled 入口迁任务中心）：
 * GRACE → EXPIRED 状态归档（认证读侧 greaterThan(now) 已天然拒绝）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component("applicationSecretExpireJobHandler")
class ApplicationSecretExpireJobHandler(
    private val applicationSecretService: ApplicationSecretService
) : JobHandler {

    private val logger = LoggerFactory.getLogger(javaClass)

    override fun execute(param: String?): String? {
        val expired = applicationSecretService.expireGraceSecrets()
        if (expired > 0) {
            logger.info("[ApplicationSecretExpire] 归档 {} 个 GRACE 客户端密钥", expired)
        }
        return "expired=$expired"
    }
}

/**
 * 过期授权记录清理任务（原 @Scheduled 入口迁任务中心）：
 * 全部令牌过期满保留窗口（7 天）的 authn_oauth2_authorizations 行分批删除。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component("oauth2AuthorizationCleanupJobHandler")
class OAuth2AuthorizationCleanupJobHandler(
    private val oauth2AuthorizationCleanupJob: OAuth2AuthorizationCleanupJob
) : JobHandler {

    private val logger = LoggerFactory.getLogger(javaClass)

    override fun execute(param: String?): String? {
        val purged = oauth2AuthorizationCleanupJob.purge(LocalDateTime.now())
        if (purged > 0) {
            logger.info("[OAuth2AuthorizationCleanup] 清理 {} 条过期授权记录", purged)
        }
        return "purged=$purged"
    }
}
