package net.uiam.agent.subagent

import com.nimbusds.jwt.SignedJWT
import org.jooq.DSLContext
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Value
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import org.springframework.security.oauth2.jwt.JwtEncoder
import org.springframework.security.oauth2.jwt.JwtEncoderParameters
import org.springframework.stereotype.Service
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.security.McpSecurityProperties
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.AuthzPermissions
import net.uiam.db.tables.AuthzRolePermissions
import net.uiam.db.tables.AuthzSubjectRoles
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.concurrent.ConcurrentHashMap

data class EphemeralSubTokenReq(
    val parentAgentUuid: String = "",
    val taskId: String = "",
    val subAgentRole: String = "worker",
    val requestedScopes: List<String> = emptyList(),
    val parentPermissions: List<String> = emptyList(),
    val ttlSeconds: Long? = null,
    val audience: String? = null
)

data class EphemeralSubTokenResp(
    val subToken: String,
    val parentAgentUuid: String,
    val taskId: String,
    val subAgentRole: String,
    val grantedScopes: List<String>,
    val delegationMode: String = "ephemeral_sub_agent",
    val expiresIn: Long,
    val expiresAt: OffsetDateTime
)

data class EphemeralSubTokenIntrospectResp(
    val active: Boolean,
    val reason: String? = null,
    val parentAgentUuid: String? = null,
    val taskId: String? = null,
    val subAgentRole: String? = null,
    val grantedScopes: List<String> = emptyList(),
    val expiresAt: OffsetDateTime? = null
)

/**
 * Ephemeral Sub-Agent 任务态派生令牌服务（ADR-6 / P0-2 完整闭环）。
 *
 * - 不写入永久 Agent 目录；
 * - 强绑定 `parent_agent_uuid + task_id`，权限严格裁剪为父级权限子集；
 * - 分钟级 TTL（默认 300s，硬上限 1800s）；
 * - 优先经 `JwtEncoder` 签发真实 UIAM RS256 JWT（含 `delegation_mode=ephemeral_sub_agent` + `task_id` + `parent_agent_id`）；
 * - 完整载荷同步写入 Redis（支持多节点跨实例 introspect 与按 `task_id` 级联吊销）。
 */
@Service
open class EphemeralSubAgentService(
    private val agentIdentityRepository: AgentIdentityRepository,
    redisProvider: ObjectProvider<StringRedisTemplate>? = null,
    private val jwtEncoderProvider: ObjectProvider<JwtEncoder>? = null,
    private val dslProvider: ObjectProvider<DSLContext>? = null,
    private val mcpSecurityPropertiesProvider: ObjectProvider<McpSecurityProperties>? = null,
    @Value("\${uiam.oauth2.issuer-url:http://localhost:8081}")
    private val issuerUrl: String = "http://localhost:8081"
) {
    private val redis: StringRedisTemplate? = runCatching { redisProvider?.ifAvailable }.getOrNull()

    data class StoredSubToken(
        val parentAgentUuid: String = "",
        val taskId: String = "",
        val subAgentRole: String = "worker",
        val grantedScopes: List<String> = emptyList(),
        val expiresAtEpoch: Long = 0L
    )

    private val localTokens = ConcurrentHashMap<String, StoredSubToken>()
    private val localRevokedTasks = ConcurrentHashMap<String, Long>()

    companion object {
        const val DEFAULT_TTL_SECONDS = 300L
        const val MAX_TTL_SECONDS = 1800L
    }

    open fun issueSubToken(tenantId: Long, req: EphemeralSubTokenReq): EphemeralSubTokenResp {
        val parentUuid = req.parentAgentUuid.trim()
        val taskId = req.taskId.trim()
        throwError(should = parentUuid.isEmpty(), errorCode = ErrorCodeEnum.VALIDATION_ERROR, "parent_agent_uuid 不能为空")
        throwError(should = taskId.isEmpty(), errorCode = ErrorCodeEnum.VALIDATION_ERROR, "task_id 不能为空")

        val parent = agentIdentityRepository.findByUuid(parentUuid)
            ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "父 Agent 不存在: $parentUuid")
        if (parent.tenantId != tenantId) {
            throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "父 Agent 不在当前租户内: $parentUuid")
        }
        if (parent.lifecycleStatus != AgentIdentityEntity.LIFECYCLE_ACTIVE) {
            throwError(ErrorCodeEnum.AGENT_AIC_STATUS_INVALID, "父 Agent 非 ACTIVE 状态，禁止派生子令牌")
        }
        if (isTaskRevoked(tenantId, taskId)) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "task_id 已被吊销，禁止继续派生子令牌: $taskId")
        }

        val saMembershipId = parent.applicationId?.let(agentIdentityRepository::findServiceAccountMembershipIdByApplicationId)
        val dbParentPerms = loadParentRbacPermissions(tenantId, saMembershipId)
        val declaredParentPerms = req.parentPermissions.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        val effectiveParentPerms = when {
            dbParentPerms != null && declaredParentPerms.isNotEmpty() -> dbParentPerms.intersect(declaredParentPerms)
            dbParentPerms != null -> dbParentPerms
            else -> declaredParentPerms
        }
        val requested = req.requestedScopes.map { it.trim() }.filter { it.isNotEmpty() }
        val granted = when {
            dbParentPerms != null -> requested.filter { it in effectiveParentPerms }
            effectiveParentPerms.isNotEmpty() -> requested.filter { it in effectiveParentPerms }
            else -> requested
        }
        if (requested.isNotEmpty() && (dbParentPerms != null || effectiveParentPerms.isNotEmpty()) && granted.size < requested.size) {
            throwError(ErrorCodeEnum.SCOPE_INSUFFICIENT, "Sub-Agent 请求权限超出父 Agent 权限边界")
        }

        val ttl = (req.ttlSeconds ?: DEFAULT_TTL_SECONDS).coerceIn(30L, MAX_TTL_SECONDS)
        val now = Instant.now()
        val expiresAt = now.plusSeconds(ttl)
        val jti = UuidUtils.generateV7()
        val role = req.subAgentRole.trim().ifBlank { "worker" }
        val stored = StoredSubToken(
            parentAgentUuid = parentUuid,
            taskId = taskId,
            subAgentRole = role,
            grantedScopes = granted,
            expiresAtEpoch = expiresAt.epochSecond
        )

        val tokenKey = "sub_$jti"
        val resourceIndicator = runCatching { mcpSecurityPropertiesProvider?.ifAvailable?.resourceIndicator }
            .getOrNull()?.takeIf { it.isNotBlank() } ?: "uiam-mcp"
        val targetAudience = req.audience?.trim()?.takeIf { it.isNotEmpty() } ?: resourceIndicator
        val normalizedIssuer = issuerUrl.trimEnd('/')
        val subToken = runCatching { jwtEncoderProvider?.ifAvailable }.getOrNull()?.let { encoder ->
            val parentClientId = parent.applicationId?.let(agentIdentityRepository::findClientIdByApplicationId) ?: parent.agentCode
            val claimsBuilder = JwtClaimsSet.builder()
                .issuer(normalizedIssuer)
                .subject("sub:$role")
                .audience(listOf(targetAudience))
                .id(tokenKey)
                .issuedAt(now)
                .expiresAt(expiresAt)
                .claim("principal_type", "agent")
                .claim("agent_id", parentUuid)
                .claim("parent_agent_id", parentUuid)
                .claim("client_id", parentClientId ?: "")
                .claim("tenant_id", tenantId.toString())
                .claim("space_id", (parent.spaceId ?: 0L).toString())
                .claim("autonomy_level", parent.autonomyLevel ?: "L1_SUPERVISED")
                .claim("delegation_mode", "ephemeral_sub_agent")
                .claim("task_id", taskId)
                .claim("sub_agent_role", role)
                .claim("permissions", granted)
                .claim("scope", granted.joinToString(" "))
            saMembershipId?.let { claimsBuilder.claim("membership_id", it.toString()) }
            encoder.encode(JwtEncoderParameters.from(claimsBuilder.build())).tokenValue
        } ?: tokenKey

        saveToken(tenantId, tokenKey, stored, ttl)

        return EphemeralSubTokenResp(
            subToken = subToken,
            parentAgentUuid = stored.parentAgentUuid,
            taskId = stored.taskId,
            subAgentRole = stored.subAgentRole,
            grantedScopes = stored.grantedScopes,
            expiresIn = ttl,
            expiresAt = expiresAt.atOffset(ZoneOffset.UTC)
        )
    }

    open fun introspectSubToken(tenantId: Long, subToken: String): EphemeralSubTokenIntrospectResp {
        val tokenKey = extractTokenKey(subToken)
        val stored = loadToken(tenantId, tokenKey)
            ?: return EphemeralSubTokenIntrospectResp(active = false, reason = "TOKEN_NOT_FOUND_OR_EXPIRED")
        if (Instant.now().epochSecond >= stored.expiresAtEpoch) {
            localTokens.remove("$tenantId:$tokenKey")
            return EphemeralSubTokenIntrospectResp(active = false, reason = "TOKEN_EXPIRED")
        }
        if (isTaskRevoked(tenantId, stored.taskId)) {
            return EphemeralSubTokenIntrospectResp(active = false, reason = "TASK_REVOKED", taskId = stored.taskId)
        }
        return EphemeralSubTokenIntrospectResp(
            active = true,
            parentAgentUuid = stored.parentAgentUuid,
            taskId = stored.taskId,
            subAgentRole = stored.subAgentRole,
            grantedScopes = stored.grantedScopes,
            expiresAt = Instant.ofEpochSecond(stored.expiresAtEpoch).atOffset(ZoneOffset.UTC)
        )
    }

    open fun revokeByTaskId(tenantId: Long, taskId: String): Int {
        val normTaskId = taskId.trim()
        val exp = Instant.now().plusSeconds(MAX_TTL_SECONDS).epochSecond
        localRevokedTasks["$tenantId:$normTaskId"] = exp
        redis?.opsForValue()?.set("uiam:subagent:revoked:$tenantId:$normTaskId", "1", Duration.ofSeconds(MAX_TTL_SECONDS))
        var removed = 0
        val iter = localTokens.entries.iterator()
        while (iter.hasNext()) {
            val e = iter.next()
            if (e.key.startsWith("$tenantId:") && e.value.taskId == normTaskId) {
                iter.remove()
                removed++
            }
        }
        return removed
    }

    private fun extractTokenKey(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.startsWith("sub_")) return trimmed
        return runCatching { SignedJWT.parse(trimmed).jwtClaimsSet.jwtid }.getOrNull() ?: trimmed
    }

    private fun saveToken(tenantId: Long, tokenKey: String, stored: StoredSubToken, ttl: Long) {
        localTokens["$tenantId:$tokenKey"] = stored
        val json = JacksonUtils.convertJsonStr(stored) ?: return
        redis?.opsForValue()?.set("uiam:subagent:tok:$tenantId:$tokenKey", json, Duration.ofSeconds(ttl))
    }

    private fun loadToken(tenantId: Long, tokenKey: String): StoredSubToken? {
        localTokens["$tenantId:$tokenKey"]?.let { return it }
        val raw = redis?.opsForValue()?.get("uiam:subagent:tok:$tenantId:$tokenKey") ?: return null
        return runCatching { JacksonUtils.parseObject(raw, StoredSubToken::class.java) }.getOrNull()?.also {
            localTokens["$tenantId:$tokenKey"] = it
        }
    }

    private fun loadParentRbacPermissions(tenantId: Long, saMembershipId: Long?): Set<String>? {
        val jooq = runCatching { dslProvider?.ifAvailable }.getOrNull() ?: return null
        if (saMembershipId == null) return emptySet()
        return runCatching {
            runWithoutTenantFilter {
                val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
                val rp = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS
                val p = AuthzPermissions.AUTHZ_PERMISSIONS
                jooq.selectDistinct(p.CODE)
                    .from(sr)
                    .join(rp).on(rp.ROLE_ID.eq(sr.ROLE_ID))
                    .join(p).on(p.ID.eq(rp.PERMISSION_ID))
                    .where(sr.SUBJECT_ID.eq(saMembershipId))
                    .and(sr.SUBJECT_TYPE.eq("MACHINE"))
                    .and(sr.TENANT_ID.eq(tenantId))
                    .and(sr.DELETED_AT.isNull)
                    .and(sr.EXPIRES_AT.isNull.or(sr.EXPIRES_AT.gt(java.time.LocalDateTime.now(ZoneOffset.UTC))))
                    .and(rp.DELETED_AT.isNull)
                    .and(p.DELETED_AT.isNull)
                    .and(p.STATUS.eq(1.toShort()))
                    .fetch(p.CODE)
                    .filterNotNull()
                    .toSet()
            }
        }.getOrNull()
    }

    open fun isTaskRevoked(tenantId: Long, taskId: String): Boolean {
        val redisFlag = redis?.hasKey("uiam:subagent:revoked:$tenantId:$taskId") == true
        if (redisFlag) return true
        val exp = localRevokedTasks["$tenantId:$taskId"] ?: return false
        if (Instant.now().epochSecond > exp) {
            localRevokedTasks.remove("$tenantId:$taskId")
            return false
        }
        return true
    }
}
