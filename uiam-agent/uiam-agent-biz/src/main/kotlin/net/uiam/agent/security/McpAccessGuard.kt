package net.uiam.agent.security

import jakarta.annotation.PostConstruct
import org.jooq.DSLContext
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.stereotype.Component
import net.uiam.agent.domain.enums.AgentAutonomyLevel
import net.uiam.agent.domain.model.AgentBoundary
import net.uiam.agent.subagent.EphemeralSubAgentService
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.db.tables.AgentTemplates
import net.uiam.db.tables.AuthnApplications
import net.uiam.db.tables.IdentityAgentIdentities
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.time.Duration
import java.time.Instant

/**
 * /mcp 准入守卫（spec §7 #1/#2 准入侧）。
 *
 * 签发侧的 fail-closed（Task 2/3）只保护「未来的 token」；本守卫保护
 * 「当下的请求」：aud 必须（可配）包含 resource indicator；机器主体的
 * AIC 状态非 REGISTERED 拒绝。AIC 查询带 TTL 缓存，避免每请求两次 DB 往返。
 *
 * 返回 null = 放行；非 null = 拒绝原因码（AUD_MISSING/AUD_MISMATCH/AIC_*），
 * 由 SecurityConfig 的授权决策消费并记 warn 日志。
 */
@Component
class McpAccessGuard(
    private val dsl: DSLContext,
    private val props: McpSecurityProperties,
    private val redisTemplateProvider: ObjectProvider<StringRedisTemplate>? = null,
    private val cacheInvalidator: AgentGuardCacheInvalidator? = null,
    private val ephemeralSubAgentServiceProvider: ObjectProvider<EphemeralSubAgentService>? = null
) {

    private val logger = LoggerFactory.getLogger(McpAccessGuard::class.java)

    /** Agent 准入快照（AIC + 生命周期 + Space + 自主度 + 生效 Boundary）。 */
    private data class AgentGuardState(
        val aic: String?,
        val aicStatus: String?,
        val lifecycleStatus: String?,
        val spaceId: Long = 0L,
        val autonomyLevel: String? = null,
        val deniedActions: Set<String> = emptySet(),
        val requiresApprovalFor: Set<String> = emptySet(),
        val maxDataClassification: String? = null,
        val budgets: Map<String, Any?> = emptyMap(),
        val requireDpop: Boolean = false
    ) {
        fun toBoundary(): AgentBoundary = AgentBoundary(
            deniedActions = deniedActions,
            requiresApprovalFor = requiresApprovalFor,
            maxDataClassification = maxDataClassification,
            budgets = budgets,
            requireDpop = requireDpop
        )
    }

    /** clientId → (AgentGuardState?, cachedAt)；L1 进程内短缓存（可由 Redis Pub/Sub 立即失效）。 */
    private val aicCache = java.util.concurrent.ConcurrentHashMap<String, Pair<AgentGuardState?, Instant>>()

    @PostConstruct
    fun registerInvalidationHook() {
        cacheInvalidator?.registerLocalEvictHook { clientId -> aicCache.remove(clientId) }
    }

    /** 使用配置的默认 resource indicator（props.resourceIndicator）做准入检查。 */
    fun check(jwt: Jwt): String? = check(jwt, null)

    /**
     * 同 [check]，但允许按请求覆盖 resource indicator（RFC 8707）：
     * [resourceIndicator] 为 null/blank 时回退 props.resourceIndicator，
     * /mcp 默认路径传 null，行为与原单参版本完全一致。
     */
    fun check(jwt: Jwt, resourceIndicator: String?): String? {
        if (props.requireAudience) {
            val expected = resourceIndicator?.takeIf { it.isNotBlank() } ?: props.resourceIndicator
            val aud = jwt.audience ?: emptyList()
            if (aud.isEmpty()) return "AUD_MISSING"
            if (expected !in aud) return "AUD_MISMATCH"
        }

        // 生命周期与 AIC 检查针对机器主体（machine/agent，P6 spec K.1.3）；人类 token 跳过
        if (jwt.claims["principal_type"] !in MACHINE_PRINCIPALS) return null

        // P0-2：Ephemeral Sub-Agent 令牌级联吊销守卫（先查服务含本地+Redis，回落直接查 Redis）
        if (jwt.claims["delegation_mode"]?.toString() == "ephemeral_sub_agent") {
            val taskId = jwt.claims["task_id"]?.toString()?.takeIf { it.isNotBlank() }
            val tenantId = jwt.claims["tenant_id"]?.toString()?.toLongOrNull() ?: RequestContext.getTenantId()
            if (taskId != null && tenantId != null) {
                val subSvc = runCatching { ephemeralSubAgentServiceProvider?.ifAvailable }.getOrNull()
                val revoked = if (subSvc != null) {
                    subSvc.isTaskRevoked(tenantId, taskId)
                } else {
                    runCatching { redisTemplateProvider?.ifAvailable }.getOrNull()
                        ?.hasKey("uiam:subagent:revoked:$tenantId:$taskId") == true
                }
                if (revoked) return "SUB_AGENT_TASK_REVOKED"
            }
        }

        val clientId = jwt.claims["client_id"]?.toString() ?: return null

        val state = cachedAgentState(clientId) ?: return null // 无登记行 = 普通 M2M，放行

        // 2A：lifecycle_status 非 ACTIVE（SUSPENDED/RETIRED/ORPHANED）一律拒绝
        val lifecycle = state.lifecycleStatus?.takeIf { it.isNotBlank() } ?: "ACTIVE"
        if (lifecycle != "ACTIVE") {
            return "AGENT_$lifecycle"
        }

        // P1-A：Space 硬隔离守卫（Agent 绑定了非 0 space_id 且请求上下文存在 space_id 时校验一致）
        if (state.spaceId > 0L) {
            val reqSpaceId = runCatching { RequestContext.getSpaceId() }.getOrNull()?.takeIf { it > 0L }
                ?: jwt.claims["space_id"]?.toString()?.toLongOrNull()?.takeIf { it > 0L }
            if (reqSpaceId != null && reqSpaceId != state.spaceId) {
                return "AGENT_SPACE_MISMATCH"
            }
        }

        // ADR-6 / Batch 2：高危模板/实例强制 DPoP 发送方约束（必须携带 cnf.jkt 绑定令牌）
        if (state.requireDpop) {
            val cnfJkt = (jwt.claims["cnf"] as? Map<*, *>)?.get("jkt")?.toString()?.takeIf { it.isNotBlank() }
            if (cnfJkt == null) {
                return "DPOP_REQUIRED"
            }
        }

        val hasAic = !state.aic.isNullOrBlank()
        val status = state.aicStatus ?: return null
        if (!hasAic && status == "PENDING") {
            return null
        }
        return when (status) {
            "REGISTERED" -> null
            "SUSPENDED" -> "AIC_SUSPENDED"
            "REVOKED" -> "AIC_REVOKED"
            "PENDING", "REJECTED" -> "AIC_NOT_ACTIVE"
            else -> "AIC_$status"
        }
    }

    /**
     * P1-A：运行时模板 Boundary 与自主度动作检查（供 DecisionService 与统一 PDP 调用）。
     * 返回 null 表示放行，非 null 为拒绝/拦截原因码：
     * - `BOUNDARY_ACTION_DENIED`：命中模板或实例 `denied_actions`；
     * - `AGENT_AUTONOMY_READONLY`：`L0_READONLY` 自主度禁止写/变更动作；
     * - `APPROVAL_REQUIRED`：命中 `requires_approval_for`（留给 P2-A 接 HITL 审批流程）。
     */
    fun checkActionBoundary(jwt: Jwt, actionName: String?): String? {
        if (actionName.isNullOrBlank()) return null
        if (jwt.claims["principal_type"] !in MACHINE_PRINCIPALS) return null
        val clientId = jwt.claims["client_id"]?.toString() ?: return null
        val state = cachedAgentState(clientId) ?: return null
        val boundary = state.toBoundary()
        if (boundary.isActionDenied(actionName)) {
            return "BOUNDARY_ACTION_DENIED"
        }
        val autonomy = AgentAutonomyLevel.fromCodeOrNull(state.autonomyLevel)
        if (autonomy == AgentAutonomyLevel.L0_READONLY && isLikelyMutatingAction(actionName)) {
            return "AGENT_AUTONOMY_READONLY"
        }
        if (boundary.requiresApproval(actionName)) {
            return "APPROVAL_REQUIRED"
        }
        if (autonomy == AgentAutonomyLevel.L1_SUPERVISED && isLikelyMutatingAction(actionName)) {
            return "APPROVAL_REQUIRED"
        }
        return null
    }

    /**
     * P1-B：为统一分层 PDP 导出当前请求的 `agent.*` 上下文（含自主度与生效边界）。
     */
    fun buildAgentPdpContext(jwt: Jwt, toolName: String? = null): Map<String, Any?> {
        val principalType = jwt.claims["principal_type"]?.toString()
        val clientId = jwt.claims["client_id"]?.toString()
        if (principalType !in MACHINE_PRINCIPALS || clientId.isNullOrBlank()) {
            return emptyMap()
        }
        val state = cachedAgentState(clientId)
        return buildMap {
            jwt.claims["agent_id"]?.toString()?.let { put("agent_id", it) }
            (state?.aic ?: jwt.claims["aic"]?.toString())?.let { put("aic", it) }
            (state?.autonomyLevel ?: jwt.claims["autonomy_level"]?.toString())?.let { put("autonomy_level", it) }
            if (state != null && state.spaceId > 0L) put("space_id", state.spaceId)
            put("client_id", clientId)
            if (!toolName.isNullOrBlank()) put("tool_name", toolName)
            if (state != null) {
                if (state.deniedActions.isNotEmpty()) put("denied_actions", state.deniedActions)
                if (state.requiresApprovalFor.isNotEmpty()) put("requires_approval_for", state.requiresApprovalFor)
                state.maxDataClassification?.let { put("max_data_classification", it) }
                if (state.budgets.isNotEmpty()) put("budgets", state.budgets)
            }
        }
    }

    private fun isLikelyMutatingAction(actionName: String): Boolean {
        val lower = actionName.trim().lowercase()
        return MUTATING_PREFIXES.any { lower.startsWith(it) || lower.contains(":$it") || lower.contains("_$it") }
    }

    private fun cachedAgentState(clientId: String): AgentGuardState? {
        val now = Instant.now()
        val l1Ttl = minOf(props.aicCacheTtlSeconds, L1_MAX_TTL_SECONDS)
        aicCache[clientId]?.let { (state, at) ->
            if (at.plusSeconds(l1Ttl).isAfter(now)) return state
        }
        val redis = runCatching { redisTemplateProvider?.ifAvailable }.getOrNull()
        if (redis != null) {
            val fromRedis = readFromRedis(redis, clientId)
            if (fromRedis != null) {
                val decoded = if (fromRedis == REDIS_NULL_MARKER) null else fromRedis as? AgentGuardState
                aicCache[clientId] = decoded to now
                return decoded
            }
        }
        val state = queryAgentState(clientId)
        aicCache[clientId] = state to now
        if (redis != null) {
            writeToRedis(redis, clientId, state)
        }
        return state
    }

    private fun readFromRedis(redis: StringRedisTemplate, clientId: String): Any? =
        runCatching {
            val raw = redis.opsForValue().get(AgentGuardCacheInvalidator.redisKey(clientId)) ?: return@runCatching null
            if (raw == REDIS_NULL_MARKER) return@runCatching REDIS_NULL_MARKER
            JacksonUtils.parseObject(raw, AgentGuardState::class.java)
        }.getOrNull()

    private fun writeToRedis(redis: StringRedisTemplate, clientId: String, state: AgentGuardState?) {
        runCatching {
            val payload = if (state == null) REDIS_NULL_MARKER else (JacksonUtils.convertJsonStr(state) ?: return)
            redis.opsForValue().set(
                AgentGuardCacheInvalidator.redisKey(clientId),
                payload,
                Duration.ofSeconds(props.aicCacheTtlSeconds.coerceAtLeast(1L))
            )
        }.onFailure {
            logger.debug("Redis 写入 Agent 守卫缓存失败 clientId={} err={}", clientId, it.message)
        }
    }

    /** clientId → application id → (aic, aic_status, lifecycle_status, space_id, autonomy_level, boundary)；跨租户确定性查询。 */
    private fun queryAgentState(clientId: String): AgentGuardState? = runWithoutTenantFilter {
        val app = AuthnApplications.AUTHN_APPLICATIONS
        val aic = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
        val tpl = AgentTemplates.AGENT_TEMPLATES
        val applicationId = dsl.select(app.ID)
            .from(app)
            .where(app.CLIENT_ID.eq(clientId))
            .and(app.DELETED_AT.isNull)
            .fetchOne(app.ID) ?: return@runWithoutTenantFilter null
        val row = dsl.select(
            aic.AIC,
            aic.AIC_STATUS,
            aic.LIFECYCLE_STATUS,
            aic.SPACE_ID,
            aic.AUTONOMY_LEVEL,
            aic.BOUNDARY_OVERRIDE,
            tpl.BOUNDARY
        )
            .from(aic)
            .leftJoin(tpl).on(aic.TEMPLATE_ID.eq(tpl.ID))
            .where(aic.APPLICATION_ID.eq(applicationId))
            .and(aic.DELETED_AT.isNull)
            .fetchOne() ?: return@runWithoutTenantFilter null
        val mergedBoundary = AgentBoundary.mergeTighter(
            AgentBoundary.fromJson(row[tpl.BOUNDARY]),
            AgentBoundary.fromJson(row[aic.BOUNDARY_OVERRIDE])
        )
        AgentGuardState(
            aic = row[aic.AIC],
            aicStatus = row[aic.AIC_STATUS],
            lifecycleStatus = row[aic.LIFECYCLE_STATUS],
            spaceId = row[aic.SPACE_ID] ?: 0L,
            autonomyLevel = row[aic.AUTONOMY_LEVEL],
            deniedActions = mergedBoundary.deniedActions,
            requiresApprovalFor = mergedBoundary.requiresApprovalFor,
            maxDataClassification = mergedBoundary.maxDataClassification,
            budgets = mergedBoundary.budgets,
            requireDpop = mergedBoundary.requireDpop
        )
    }

    companion object {
        /**
         * 纳入 AIC 准入检查的 principal_type：machine（P1）+ agent（P6 spec K.1.3）。
         * agent 主体的登记行即 AIC 行，对两者做同一 AIC 状态检查是等价 fail-closed。
         */
        private val MACHINE_PRINCIPALS = setOf("machine", "agent")
        private const val L1_MAX_TTL_SECONDS = 5L
        private const val REDIS_NULL_MARKER = "__NONE__"
        private val MUTATING_PREFIXES = setOf(
            "create", "update", "delete", "remove", "write", "put", "post", "patch",
            "execute", "run", "restart", "refund", "transfer", "approve", "grant", "revoke", "send"
        )
    }
}
