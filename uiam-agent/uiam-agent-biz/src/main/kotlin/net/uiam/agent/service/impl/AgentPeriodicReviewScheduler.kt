package net.uiam.agent.service.impl

import org.jooq.DSLContext
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Value
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Component
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.service.impl.WebhookServiceImpl
import net.uiam.db.tables.IdentityAgentIdentities
import java.time.LocalDateTime
import java.time.ZoneOffset

/**
 * 数字员工周期复审超期巡检任务（ADR-1 / ADR-2）：
 *
 * 定期扫描 `lifecycle_status = ACTIVE` 且 `COALESCE(last_reviewed_at, created_at) < now - reviewOverdueDays`
 * 的数字员工，向租户推送 `agent.review-overdue` Webhook 告警。
 */
@Component
open class AgentPeriodicReviewScheduler(
    private val dslProvider: ObjectProvider<DSLContext>? = null,
    private val webhookServiceProvider: ObjectProvider<WebhookServiceImpl>? = null,
    @Value("\${uiam.agent.review-overdue-days:90}")
    private val reviewOverdueDays: Long = 90L
) {
    private val logger = LoggerFactory.getLogger(AgentPeriodicReviewScheduler::class.java)

    @Scheduled(
        fixedDelayString = "\${uiam.agent.review-sweep-interval-ms:3600000}",
        initialDelay = 60000
    )
    open fun scanOverdueReviews(): Int {
        val dsl = runCatching { dslProvider?.ifAvailable }.getOrNull() ?: return 0
        val webhook = runCatching { webhookServiceProvider?.ifAvailable }.getOrNull()
        val cutoff = LocalDateTime.now(ZoneOffset.UTC).minusDays(reviewOverdueDays.coerceAtLeast(1L))
        return runCatching {
            runWithoutTenantFilter {
                val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
                val overdue = dsl.select(t.UUID, t.TENANT_ID, t.SPACE_ID, t.AGENT_CODE, t.LAST_REVIEWED_AT, t.CREATED_AT)
                    .from(t)
                    .where(t.LIFECYCLE_STATUS.eq("ACTIVE"))
                    .and(t.DELETED_AT.isNull)
                    .and(
                        t.LAST_REVIEWED_AT.lt(cutoff)
                            .or(t.LAST_REVIEWED_AT.isNull.and(t.CREATED_AT.lt(cutoff)))
                    )
                    .limit(200)
                    .fetch()
                for (row in overdue) {
                    val tenantId = row[t.TENANT_ID] ?: continue
                    val uuid = row[t.UUID] ?: continue
                    runCatching {
                        webhook?.publishEvent(
                            event = "agent.review-overdue",
                            tenantId = tenantId,
                            spaceId = row[t.SPACE_ID] ?: 0L,
                            payload = mapOf(
                                "event" to "agent.review-overdue",
                                "agent_id" to uuid,
                                "agent_code" to row[t.AGENT_CODE],
                                "last_reviewed_at" to row[t.LAST_REVIEWED_AT]?.toString(),
                                "review_overdue_days" to reviewOverdueDays
                            )
                        )
                    }
                }
                if (overdue.isNotEmpty()) {
                    logger.info("数字员工复审超期巡检命中 {} 个待复审实例（阈值 {} 天）", overdue.size, reviewOverdueDays)
                }
                overdue.size
            }
        }.onFailure {
            logger.warn("数字员工复审超期巡检异常: {}", it.message)
        }.getOrDefault(0)
    }
}
