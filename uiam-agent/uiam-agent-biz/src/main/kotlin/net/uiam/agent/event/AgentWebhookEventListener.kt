package net.uiam.agent.event

import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.beans.factory.annotation.Value
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm
import org.springframework.security.oauth2.jwt.JwsHeader
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import org.springframework.security.oauth2.jwt.JwtEncoder
import org.springframework.security.oauth2.jwt.JwtEncoderParameters
import tools.jackson.core.type.TypeReference
import tools.jackson.databind.ObjectMapper
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import org.springframework.transaction.event.TransactionPhase
import org.springframework.transaction.event.TransactionalEventListener
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.event.AgentLifecycleEvent
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.security.AgentGuardCacheInvalidator
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.event.MembershipUpdatedEvent
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.impl.WebhookServiceImpl
import java.time.OffsetDateTime

/**
 * Webhook 事件监听器（agent 域，P6 Task 9 / Task 10）
 *
 * 两个 `@TransactionalEventListener(AFTER_COMMIT)` 消费入口：
 *
 * 1. [onAgentLifecycle]——监听 agent 域的 [AgentLifecycleEvent]，原样透传 `eventType`
 *    作为 webhook 事件名推送（`agent.created` / `agent.activated` / `agent.suspended` /
 *    `agent.retired` / `agent.owner-transferred` / `agent.credentials-rotated` /
 *    `agent.aic-registered` / `agent.aic-revoked`）。
 *
 * 2. [onMembershipDisabled]——owner 离职 hook（Task 10）：SA membership 被禁用时把
 *    ACTIVE 的 agent 登记行降为 ORPHANED 并推送 `agent.orphaned`。事件驱动，
 *    零 core→agent 依赖（core 只发事件，判定与落地都在 agent 侧）。
 *    注意：`agent.orphaned` 由本方法直接走 webhook 推送，而不是再 publish 一个
 *    [AgentLifecycleEvent]——AFTER_COMMIT 回调里再发事务性事件能否被同一阶段
 *    监听器消费取决于同步状态，直接复用私有推送路径行为确定。
 *
 * 单独建一个 listener 而不是放进 core 的 `WebhookEventListener`：agent 域的事件由
 * agent 模块自己消费更清晰（core 域的 listener 不依赖 agent 模块）。
 *
 * 在 `@TransactionalEventListener(AFTER_COMMIT)` 阶段消费，确保只有业务事务提交成功后
 * 才推送 webhook，避免因业务回滚产生幽灵事件。同时，由于消费发生在不同线程，事件对象
 * 自带 scope（tenantId / spaceId），不依赖 `RequestContext` ThreadLocal。
 *
 * 推送/转换失败仅告警不传播——事务已提交，监听器不得影响主流程。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@Component
class AgentWebhookEventListener(
    private val webhookService: WebhookServiceImpl,
    @Qualifier("internalJsonMapper")
    private val objectMapper: ObjectMapper,
    private val membershipRepository: MembershipRepository,
    private val agentIdentityRepository: AgentIdentityRepository,
    private val guardCacheInvalidator: AgentGuardCacheInvalidator? = null,
    private val jwtEncoderProvider: ObjectProvider<JwtEncoder>? = null,
    @Value("\${uiam.oauth2.issuer-url:http://localhost:8081}")
    private val issuerUrl: String = "http://localhost:8081"
) {

    private val logger = LoggerFactory.getLogger(AgentWebhookEventListener::class.java)
    private val mapTypeRef = object : TypeReference<Map<String, Any?>>() {}

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onAgentLifecycle(event: AgentLifecycleEvent) {
        publishLifecycle(event)
    }

    /**
     * owner 离职 hook（P6 Task 10）：SA membership 禁用 → ACTIVE 登记行 ORPHANED。
     *
     * 两步判定（brief 为权威）：
     * ① 快速过滤——`changes["status"]["to"] == 0` 才可能是禁用；非禁用变更直接返回，
     *    连回查都不发生。changes 形状**不作契约**，仅作廉价预筛。
     * ② 权威回查——按 `event.membershipId`（雪花 PK）跨租户单行回查
     *    [MembershipRepository.findMembershipByIdUnscoped]，memberType == SERVICE_ACCOUNT、
     *    application_id 非空、status == 0 全部以库内行为准。
     *
     * 命中后 [AgentIdentityRepository.findByApplicationId] 定位登记行，仅
     * `lifecycleStatus == ACTIVE` 时降 ORPHANED（E.4：只冻结新签发，**不撤存量
     * token、不动 application**）。ACTIVE 守卫同时天然避免 retire/suspend 联动
     * disable membership 时的竞态改写——它们先落 RETIRED/SUSPENDED 再联动。
     * 读路径 [AgentIdentityRepository.map] 将 null lifecycle 归一为 ACTIVE，
     * 因此 legacy 行（P6 前登记）同样按 ACTIVE 参与判定。
     *
     * 命中即 `log.warn`（通知语义；租户管理员通知通道为 P8）。
     */
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onMembershipDisabled(event: MembershipUpdatedEvent) {
        // ① 快速过滤：仅禁用类变更继续（形状异常视为非禁用，与 core WebhookEventListener 同款取法）
        val statusTo = (event.changes["status"] as? Map<*, *>)?.get("to") as? Int
        if (statusTo != MembershipEntity.STATUS_DISABLED) {
            return
        }
        try {
            // ② 权威回查：AFTER_COMMIT 消费可能不在请求线程上下文中，按 PK 跨租户定位
            val membership = membershipRepository.findMembershipByIdUnscoped(event.membershipId)
            if (membership == null) {
                logger.warn(
                    "membership 禁用事件回查失败，跳过 orphan 判定: membershipId={}, membershipUuid={}",
                    event.membershipId, event.membershipUuid
                )
                return
            }
            // 以库内状态为准（changes 只是预筛）
            if (membership.status != MembershipEntity.STATUS_DISABLED) {
                return
            }

            // 分支 A（P6 原 path）：SA / AGENT membership 自身被禁用
            if (membership.memberType in MembershipEntity.MACHINE_MEMBER_TYPES) {
                val applicationId = membership.applicationId ?: return
                val agent = agentIdentityRepository.findByApplicationId(applicationId) ?: return
                orphanAgentIfActive(agent, event.tenantId, event.tenantCode, membership.spaceId ?: 0L, event.membershipId)
                return
            }

            // 分支 B（P1-A 修复）：人类 Owner 离职/禁用 → 将其名下全部 ACTIVE 数字员工置 ORPHANED
            val ownerIdentityId = membership.identityId ?: return
            val ownedAgents = agentIdentityRepository.findActiveAgentsByOwnerUserId(ownerIdentityId, event.tenantId)
            for (agent in ownedAgents) {
                orphanAgentIfActive(
                    agent = agent,
                    tenantId = agent.tenantId ?: event.tenantId,
                    tenantCode = event.tenantCode,
                    spaceId = agent.spaceId ?: membership.spaceId ?: 0L,
                    triggerMembershipId = event.membershipId
                )
            }
        } catch (e: Exception) {
            logger.warn("membership 禁用 orphan hook 处理失败 membershipId={} err={}", event.membershipId, e.message)
        }
    }

    private fun orphanAgentIfActive(
        agent: AgentIdentityEntity,
        tenantId: Long,
        tenantCode: String?,
        spaceId: Long,
        triggerMembershipId: Long
    ) {
        if (agent.lifecycleStatus != AgentIdentityEntity.LIFECYCLE_ACTIVE) {
            return
        }
        // 孤儿化只冻结新签发——不撤存量 token、不动 application
        agent.lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ORPHANED
        agent.updatedAt = OffsetDateTime.now()
        agentIdentityRepository.update(agent)
        agent.applicationId?.let { appId ->
            agentIdentityRepository.findClientIdByApplicationId(appId)?.let { guardCacheInvalidator?.evict(it) }
        }

        logger.warn(
            "Agent 归属人离职，主体孤儿化（冻结新签发）: agentUuid={}, applicationId={}, triggerMembershipId={}, tenantId={}",
            agent.uuid, agent.applicationId, triggerMembershipId, tenantId
        )
        publishLifecycle(
            AgentLifecycleEvent(
                eventType = EVENT_AGENT_ORPHANED,
                agentId = agent.uuid ?: "",
                agentCode = agent.agentCode,
                tenantId = tenantId,
                tenantCode = tenantCode,
                spaceId = spaceId,
                ownerTeamUuid = agent.ownerTeamId?.let(agentIdentityRepository::ownerTeamUuidById),
                ownerUserUuid = agent.ownerUserId?.let(agentIdentityRepository::ownerUserUuidById)
            )
        )
    }

    /**
     * 推送 `agent.*` 生命周期 Webhook：保留原顶层字段向后兼容，同时附加
     * `{event, data: {agent_id, agent_code, tenant_code, owner_team_uuid, owner_user_uuid, occurred_at}}`
     * 标准信封（与 core `user.*` Webhook 口径对齐，便于 外部编排器 等接收器统一消费）。
     */
    private fun publishLifecycle(event: AgentLifecycleEvent) {
        try {
            val payloadMap = LinkedHashMap<String, Any?>(objectMapper.convertValue(event, mapTypeRef))
            val data = LinkedHashMap<String, Any?>()
            data["agent_id"] = event.agentId
            if (event.agentCode != null) data["agent_code"] = event.agentCode
            if (event.tenantCode != null) data["tenant_code"] = event.tenantCode
            if (event.ownerTeamUuid != null) data["owner_team_uuid"] = event.ownerTeamUuid
            if (event.ownerUserUuid != null) data["owner_user_uuid"] = event.ownerUserUuid
            data["occurred_at"] = event.occurredAt
            payloadMap["event"] = event.eventType
            payloadMap["data"] = data

            // P3-A + Batch 2: 随生命周期事件同步附带 CAEP/SSF 标准格式 SET 载荷 + RFC 8417 签名 secevent+jwt
            val caepEventUri = mapToCaepEventUri(event.eventType)
            if (caepEventUri != null) {
                val nowInstant = java.time.Instant.now()
                val nowEpoch = nowInstant.epochSecond
                val jti = java.util.UUID.randomUUID().toString()
                val eventsClaim = mapOf(
                    caepEventUri to mapOf(
                        "subject" to mapOf("format" to "opaque", "id" to event.agentId),
                        "initiating_entity" to "policy",
                        "reason_admin" to mapOf("en" to event.eventType),
                        "event_timestamp" to nowEpoch
                    )
                )
                val normalizedIssuer = issuerUrl.trimEnd('/')
                payloadMap["caep"] = mapOf(
                    "iss" to normalizedIssuer,
                    "jti" to jti,
                    "iat" to nowEpoch,
                    "events" to eventsClaim
                )
                runCatching {
                    jwtEncoderProvider?.ifAvailable?.let { encoder ->
                        val header = JwsHeader.with(SignatureAlgorithm.RS256)
                            .type("secevent+jwt")
                            .build()
                        val claims = JwtClaimsSet.builder()
                            .issuer(normalizedIssuer)
                            .id(jti)
                            .issuedAt(nowInstant)
                            .claim("events", eventsClaim)
                            .build()
                        payloadMap["caep_set_jwt"] = encoder.encode(JwtEncoderParameters.from(header, claims)).tokenValue
                    }
                }
            }
            webhookService.publishEvent(event.eventType, event.tenantId, event.spaceId, payloadMap)
        } catch (e: Exception) {
            logger.warn("Agent 生命周期 webhook 事件推送失败 eventType={} err={}", event.eventType, e.message)
        }
    }

    private fun mapToCaepEventUri(eventType: String): String? = when (eventType) {
        "agent.suspended", "agent.retired", "agent.orphaned" ->
            "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
        "agent.credentials-rotated" ->
            "https://schemas.openid.net/secevent/caep/event-type/credential-change"
        "agent.autonomy-downgraded" ->
            "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change"
        else -> null
    }

    companion object {
        /** owner 离职孤儿化事件类型（P6 Task 10） */
        const val EVENT_AGENT_ORPHANED = "agent.orphaned"
    }
}
