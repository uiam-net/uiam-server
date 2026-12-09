package net.uiam.authn.service.impl

import org.jooq.DSLContext
import org.slf4j.LoggerFactory
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.stereotype.Service
import net.uiam.authn.domain.enums.TokenExchangeTypeEnum
import net.uiam.authn.domain.resp.TokenExchangeResp
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.ITokenExchangeService
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.db.tables.AuthzPermissions
import net.uiam.db.tables.AuthzRolePermissions
import net.uiam.db.tables.AuthzSubjectRoles
import net.uiam.db.tables.IdentityAgentIdentities
import net.uiam.db.tables.AgentTemplates
import tech.zhenbei.unilibs.common.util.json.JacksonUtils

/**
 * Token Exchange 服务实现（P2：RFC 8693 OAuth 2.0 Token Exchange）。
 *
 * 落地权限决策逻辑（交集 / impersonation / delegation），实际的 JWT 生成由
 * [net.uiam.protocol.oidc.authentication.OAuth2TokenExchangeAuthenticationProvider]
 * 完成——本服务返回的 [TokenExchangeResp] 携带权限决策结果（permissions /
 * exchangeType / scope），accessToken 字段留空占位，由 provider 生成 token 后填充。
 *
 * ## 两种模式
 *
 * - **Impersonation**（actorJwt == null）：完全代表用户，继承用户全部权限，无 act claim。
 * - **Delegation**（actorJwt != null）：代表用户但保留 client 身份，权限 = app ∩ user，
 *   exchanged token 带 act claim。
 *
 * ## maxPermissionLevel 上限
 *
 * 应用的 `maxPermissionLevel`（system_admin > tenant_admin > tenant_user）作为权限上限：
 * 即使用户权限超出应用声明的级别，交集后也会被裁剪到应用允许的范围内。
 *
 * @author UIAM Team
 * @since 2026-02-24
 * @updated 2026-07-17 P2: 落地真实实现（替换 UnsupportedOperationException stub）
 */
@Service
open class TokenExchangeServiceImpl(
    private val applicationRepository: ApplicationRepository,
    private val dsl: DSLContext? = null
) : ITokenExchangeService {

    private val logger = LoggerFactory.getLogger(TokenExchangeServiceImpl::class.java)

    /** RFC 8693 token-exchange grant type URI。 */
    private val TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"

    /** 标准 OIDC 身份 scope（不视为业务权限授权，避免低信任 DCR 凭 openid 绕过业务权限收紧）。 */
    private val OIDC_STANDARD_SCOPES = setOf("openid", "profile", "email", "phone", "address", "offline_access")

    /** maxPermissionLevel 的级别排序（数值越大权限越高）。 */
    private val PERMISSION_LEVEL_RANK = mapOf(
        "system_admin" to 3,
        "tenant_admin" to 2,
        "tenant_user" to 1
    )

    override fun exchangeToken(
        subjectJwt: Jwt,
        actorJwt: Jwt?,
        clientId: String?,
        requestedTokenType: String?,
        scope: String?,
        tenantId: Long,
        targetAgentUuid: String?
    ): TokenExchangeResp {
        // 1. 客户端校验
        if (clientId.isNullOrBlank()) {
            logger.warn("Token exchange rejected: missing clientId")
            return failureResp(tenantId, clientId, "missing_client_id", "客户端 ID 缺失")
        }
        if (!isGrantTypeAllowed(clientId, TOKEN_EXCHANGE_GRANT_TYPE)) {
            logger.warn("Token exchange rejected: client {} not allowed for token-exchange grant", clientId)
            return failureResp(tenantId, clientId, "unauthorized_client", "客户端未授权 token-exchange grant")
        }

        // 2. 模式判定：有 actor → delegation；已登记 Agent 或 Broker 托管型 Agent 禁用无痕 impersonation，强制走 delegation（ADR-2 / Batch 2A）
        val normalizedTargetAgent = targetAgentUuid?.trim()?.takeIf { it.isNotEmpty() }
        val isRegisteredAgent = normalizedTargetAgent != null || isRegisteredAgentClient(clientId)
        val exchangeType = if (actorJwt != null || isRegisteredAgent) {
            TokenExchangeTypeEnum.DELEGATION
        } else {
            TokenExchangeTypeEnum.IMPERSONATION
        }

        // 3. 用户权限（多跳优先读 subject_token 的 permissions claim；第 1 跳真实人类 JWT 缺失时按 DB RBAC 实时加载；
        //    Batch 2A：若 subject_token 来自外部 MCP / DCR 客户端，强制按上游 granted scope 收紧上限）
        val userPermissions = resolveSubjectPermissions(subjectJwt, tenantId)
        logger.debug("Token exchange: clientId={}, targetAgent={}, mode={}, userPermissions={}", clientId, normalizedTargetAgent, exchangeType.value, userPermissions.size)

        // 4. 权限决策
        val grantedPermissions: Set<String> = when (exchangeType) {
            TokenExchangeTypeEnum.DELEGATION -> {
                val appPermissions = if (normalizedTargetAgent != null) {
                    loadHostedAgentRbacPermissions(normalizedTargetAgent, tenantId)
                } else {
                    resolveActorPermissions(clientId, tenantId)
                }
                val intersected = intersectPermissions(appPermissions, userPermissions)
                val capped = applyMaxPermissionLevelCap(intersected, clientId)
                if (normalizedTargetAgent != null) {
                    filterByHostedAgentBoundary(capped, normalizedTargetAgent)
                } else {
                    filterByAgentBoundary(capped, clientId)
                }
            }
            TokenExchangeTypeEnum.IMPERSONATION -> {
                // impersonation 仅限非 Agent 特权客户端，仍受 maxPermissionLevel 上限约束
                applyMaxPermissionLevelCap(userPermissions, clientId)
            }
        }

        // 5. scope 决策（交集模式裁剪到允许的 scope）
        val grantedScope = resolveGrantedScope(scope, clientId, exchangeType)

        logger.info(
            "Token exchange success: clientId={}, mode={}, grantedPermissions={}, grantedScope={}",
            clientId, exchangeType.value, grantedPermissions.size, grantedScope
        )

        return TokenExchangeResp(
            accessToken = "",  // 占位：provider 生成 JWT 后填充
            expiresIn = 3600L,
            scope = grantedScope,
            exchangeType = exchangeType.value,
            permissions = grantedPermissions,
            actorClientId = if (exchangeType == TokenExchangeTypeEnum.DELEGATION) clientId else null
        )
    }

    override fun isGrantTypeAllowed(clientId: String, grantType: String): Boolean {
        val app = applicationRepository.findAppByClientId(clientId) ?: return false
        val allowedGrants = parseJsonArray(app.allowedGrantTypes)
        return grantType in allowedGrants
    }

    override fun isScopeAllowed(clientId: String, scope: String): Boolean {
        val app = applicationRepository.findAppByClientId(clientId) ?: return false
        val allowedScopes = parseJsonArray(app.allowedScopes)
        // 空白表示不限（兼容历史数据）；否则需精确包含
        return allowedScopes.isEmpty() || scope in allowedScopes
    }

    override fun getApplicationPermissions(clientId: String): Set<String> {
        val rbacPerms = loadMachineRbacPermissions(clientId)
        if (rbacPerms.isNotEmpty()) {
            return rbacPerms
        }
        val app = applicationRepository.findAppByClientId(clientId) ?: return emptySet()
        // 非 Agent 普通 M2M 无角色绑定时，兼容回落 allowedScopes
        return parseJsonArray(app.allowedScopes).toSet()
    }

    override fun intersectPermissions(
        applicationPermissions: Set<String>,
        userPermissions: Set<String>
    ): Set<String> {
        return applicationPermissions.intersect(userPermissions)
    }

    // ========== 内部辅助 ==========

    /** 解析被代表主体权限：优先取多跳 JWT permissions claim，缺失时按主体类型（USER / MACHINE）实时查 RBAC 表，再叠加外部客户端 Scope 上限。 */
    private fun resolveSubjectPermissions(subjectJwt: Jwt, tenantId: Long): Set<String> {
        val fromClaim = extractPermissions(subjectJwt)
        val basePerms = if (fromClaim.isNotEmpty()) {
            fromClaim
        } else {
            val membershipId = subjectJwt.claims["membership_id"]?.toString()?.toLongOrNull()
                ?: subjectJwt.claims["user_id"]?.toString()?.toLongOrNull()
                ?: return emptySet()
            val effectiveTenantId = subjectJwt.claims["tenant_id"]?.toString()?.toLongOrNull() ?: tenantId
            val principalType = subjectJwt.claims["principal_type"]?.toString()
            val isMachineOrAgentSubject = subjectJwt.claims["user_id"] == null ||
                principalType in setOf("agent", "machine", "client")
            val subjectType = if (isMachineOrAgentSubject) "MACHINE" else "USER"
            loadRbacPermissions(membershipId, subjectType, effectiveTenantId)
        }
        return capByExternalCallerScopes(subjectJwt, basePerms)
    }

    /**
     * Batch 2A（Agent-as-a-Tool / Codex 外部调用防横向提权）：
     * 若 subject_token 来自外部 MCP 客户端或动态注册客户端（`client_trust_level` 为
     * `EXTERNAL_MCP_CLIENT` / `UNTRUSTED_DCR`），将主体权限严格收紧到该令牌获授的非标准 OIDC scope 集合内。
     */
    internal fun capByExternalCallerScopes(subjectJwt: Jwt, permissions: Set<String>): Set<String> {
        if (permissions.isEmpty()) return permissions
        val trustLevel = subjectJwt.claims["client_trust_level"]?.toString()?.trim()?.uppercase()
        if (trustLevel != "EXTERNAL_MCP_CLIENT" && trustLevel != "UNTRUSTED_DCR") {
            return permissions
        }
        val grantedScopes = extractGrantedScopes(subjectJwt)
            .filterNot { it in OIDC_STANDARD_SCOPES }
            .toSet()
        // 外部低信任客户端若未获授任何业务 scope，fail-closed 返回空集
        if (grantedScopes.isEmpty()) return emptySet()
        return permissions.filter { perm ->
            grantedScopes.any { pattern -> matchesScopePattern(perm, pattern) }
        }.toSet()
    }

    private fun extractGrantedScopes(jwt: Jwt): Set<String> {
        val raw = jwt.claims["scope"] ?: jwt.claims["scp"] ?: return emptySet()
        return when (raw) {
            is String -> raw.split(" ").map { it.trim() }.filter { it.isNotEmpty() }.toSet()
            is Collection<*> -> raw.mapNotNull { it?.toString()?.trim()?.takeIf(String::isNotEmpty) }.toSet()
            else -> emptySet()
        }
    }

    private fun matchesScopePattern(permission: String, pattern: String): Boolean {
        if (pattern == "*" || pattern == permission) return true
        if (pattern.endsWith("*")) {
            val prefix = pattern.removeSuffix("*")
            return permission.startsWith(prefix)
        }
        return false
    }

    /** Batch 2A：按托管型数字员工自身 membership_id 加载其 RBAC 角色权限。 */
    private fun loadHostedAgentRbacPermissions(targetAgentUuid: String, tenantId: Long?): Set<String> {
        val jooq = dsl ?: return emptySet()
        val membershipId = runCatching {
            runWithoutTenantFilter {
                val ag = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
                val row = jooq.select(ag.MEMBERSHIP_ID, ag.APPLICATION_ID)
                    .from(ag)
                    .where(ag.UUID.eq(targetAgentUuid))
                    .and(ag.DELETED_AT.isNull)
                    .limit(1)
                    .fetchOne() ?: return@runWithoutTenantFilter null
                row[ag.MEMBERSHIP_ID] ?: row[ag.APPLICATION_ID]?.let { appId ->
                    applicationRepository.findAppById(appId)?.clientId?.let { cid ->
                        applicationRepository.findServiceAccountMembershipIdByClientId(cid)
                    }
                }
            }
        }.getOrNull() ?: return emptySet()
        return loadRbacPermissions(membershipId, "MACHINE", tenantId)
    }

    /** Batch 2A：按托管型数字员工的模板与实例 boundary.denied_actions 过滤权限。 */
    private fun filterByHostedAgentBoundary(permissions: Set<String>, targetAgentUuid: String): Set<String> {
        if (permissions.isEmpty()) return permissions
        val jooq = dsl ?: return permissions
        val deniedPatterns = runCatching {
            runWithoutTenantFilter {
                val ag = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
                val tpl = AgentTemplates.AGENT_TEMPLATES
                val row = jooq.select(ag.BOUNDARY_OVERRIDE, tpl.BOUNDARY)
                    .from(ag)
                    .leftJoin(tpl).on(ag.TEMPLATE_ID.eq(tpl.ID))
                    .where(ag.UUID.eq(targetAgentUuid))
                    .and(ag.DELETED_AT.isNull)
                    .limit(1)
                    .fetchOne() ?: return@runWithoutTenantFilter emptySet()
                extractDeniedActions(row[tpl.BOUNDARY]) + extractDeniedActions(row[ag.BOUNDARY_OVERRIDE])
            }
        }.getOrDefault(emptySet())
        if (deniedPatterns.isEmpty()) return permissions
        return permissions.filterNot { perm ->
            deniedPatterns.any { pattern ->
                pattern == "*" || pattern == perm || (pattern.endsWith("*") && perm.startsWith(pattern.removeSuffix("*")))
            }
        }.toSet()
    }

    /** 解析调用方（Agent / M2M）有效权限：Agent 强制按自身 RBAC 角色加载（不回落 allowedScopes 误算）。 */
    private fun resolveActorPermissions(clientId: String, tenantId: Long): Set<String> {
        if (isRegisteredAgentClient(clientId)) {
            return loadMachineRbacPermissions(clientId, tenantId)
        }
        return getApplicationPermissions(clientId)
    }

    private fun isRegisteredAgentClient(clientId: String): Boolean {
        val jooq = dsl ?: return false
        val app = applicationRepository.findAppByClientId(clientId) ?: return false
        val appId = app.id ?: return false
        return runCatching {
            runWithoutTenantFilter {
                val ag = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
                jooq.fetchExists(
                    jooq.selectOne()
                        .from(ag)
                        .where(ag.APPLICATION_ID.eq(appId))
                        .and(ag.DELETED_AT.isNull)
                )
            }
        }.getOrDefault(false)
    }

    private fun loadMachineRbacPermissions(clientId: String, tenantId: Long? = null): Set<String> {
        val membershipId = applicationRepository.findServiceAccountMembershipIdByClientId(clientId)
            ?: return emptySet()
        return loadRbacPermissions(membershipId, "MACHINE", tenantId)
    }

    private fun loadRbacPermissions(subjectId: Long, subjectType: String, tenantId: Long?): Set<String> {
        val jooq = dsl ?: return emptySet()
        return runCatching {
            runWithoutTenantFilter {
                val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
                val rp = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS
                val p = AuthzPermissions.AUTHZ_PERMISSIONS
                var cond = sr.SUBJECT_ID.eq(subjectId)
                    .and(sr.SUBJECT_TYPE.eq(subjectType))
                    .and(sr.DELETED_AT.isNull)
                    .and(rp.DELETED_AT.isNull)
                    .and(p.DELETED_AT.isNull)
                    .and(p.STATUS.eq(1.toShort()))
                if (tenantId != null && tenantId > 0L) {
                    cond = cond.and(sr.TENANT_ID.eq(tenantId))
                }
                jooq.selectDistinct(p.CODE)
                    .from(sr)
                    .join(rp).on(sr.ROLE_ID.eq(rp.ROLE_ID))
                    .join(p).on(rp.PERMISSION_ID.eq(p.ID))
                    .where(cond)
                    .fetch(p.CODE)
                    .filterNotNull()
                    .toSet()
            }
        }.getOrDefault(emptySet())
    }

    /** 应用模板与实例的 boundary.denied_actions 过滤（ADR-2：只严不宽天花板）。 */
    private fun filterByAgentBoundary(permissions: Set<String>, clientId: String): Set<String> {
        if (permissions.isEmpty()) return permissions
        val jooq = dsl ?: return permissions
        val appId = applicationRepository.findAppByClientId(clientId)?.id ?: return permissions
        val deniedPatterns = runCatching {
            runWithoutTenantFilter {
                val ag = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
                val tpl = AgentTemplates.AGENT_TEMPLATES
                val row = jooq.select(ag.BOUNDARY_OVERRIDE, tpl.BOUNDARY)
                    .from(ag)
                    .leftJoin(tpl).on(ag.TEMPLATE_ID.eq(tpl.ID))
                    .where(ag.APPLICATION_ID.eq(appId))
                    .and(ag.DELETED_AT.isNull)
                    .limit(1)
                    .fetchOne() ?: return@runWithoutTenantFilter emptySet()
                extractDeniedActions(row[tpl.BOUNDARY]) + extractDeniedActions(row[ag.BOUNDARY_OVERRIDE])
            }
        }.getOrDefault(emptySet())
        if (deniedPatterns.isEmpty()) return permissions
        return permissions.filterNot { perm -> matchesAnyPattern(perm, deniedPatterns) }.toSet()
    }

    private fun extractDeniedActions(json: String?): Set<String> {
        if (json.isNullOrBlank()) return emptySet()
        val map = runCatching { JacksonUtils.parseMap(json) }.getOrNull() ?: return emptySet()
        val raw = map["denied_actions"] ?: map["deniedActions"] ?: return emptySet()
        return (raw as? Collection<*>)
            ?.mapNotNull { it?.toString()?.trim()?.takeIf { s -> s.isNotEmpty() } }
            ?.toSet()
            ?: emptySet()
    }

    private fun matchesAnyPattern(target: String, patterns: Set<String>): Boolean {
        for (pattern in patterns) {
            if (pattern == "*") return true
            if (pattern.equals(target, ignoreCase = true)) return true
            if (pattern.endsWith("*") && target.startsWith(pattern.dropLast(1), ignoreCase = true)) return true
        }
        return false
    }

    private fun filterPermissionsByRequestedScopes(permissions: Set<String>, grantedScope: String): Set<String> {
        if (permissions.isEmpty() || grantedScope.isBlank()) return permissions
        val nonOidcScopes = grantedScope.split(" ")
            .map { it.trim() }
            .filter { it.isNotEmpty() && it !in OIDC_BASE_SCOPES }
            .toSet()
        if (nonOidcScopes.isEmpty()) return permissions
        val filtered = permissions.filter { perm ->
            perm in nonOidcScopes || nonOidcScopes.any { s ->
                s.endsWith("*") && perm.startsWith(s.dropLast(1))
            }
        }.toSet()
        return filtered.ifEmpty { permissions }
    }

    /** 从 JWT 的 permissions claim 提取权限集合（兼容 List 和空格分隔 String）。 */
    @Suppress("UNCHECKED_CAST")
    private fun extractPermissions(jwt: Jwt): Set<String> {
        val raw = jwt.claims["permissions"] ?: return emptySet()
        return when (raw) {
            is Collection<*> -> raw.mapNotNull { it?.toString() }.toSet()
            is String -> raw.split(" ", ",").map { it.trim() }.filter { it.isNotEmpty() }.toSet()
            else -> emptySet()
        }
    }

    /** 解析 JSON 数组字符串（null/空 → 空列表）。 */
    private fun parseJsonArray(json: String?): List<String> {
        if (json.isNullOrBlank()) return emptyList()
        return try {
            JacksonUtils.parseList(json, String::class.java) ?: emptyList()
        } catch (e: Exception) {
            logger.warn("Failed to parse JSON array: {}", json, e)
            emptyList()
        }
    }

    /**
     * 按应用的 maxPermissionLevel 裁剪权限。
     *
     * 当前实现：maxPermissionLevel 作为"级别上限"的语义标记。由于权限字符串
     * 与级别的映射是业务约定（如 `system:*` 前缀对应 system_admin 级别），
     * 这里做保守处理——若 app 无 maxPermissionLevel（null），不裁剪；
     * 若有，过滤掉明显超出级别的权限（前缀匹配）。
     *
     * 这是一个可扩展点：后续可接入更细粒度的权限级别映射。
     */
    private fun applyMaxPermissionLevelCap(permissions: Set<String>, clientId: String): Set<String> {
        val app = applicationRepository.findAppByClientId(clientId) ?: return permissions
        val maxLevel = app.maxPermissionLevel ?: return permissions
        val maxRank = PERMISSION_LEVEL_RANK[maxLevel] ?: return permissions

        // 简单前缀映射：system:* 需 system_admin，tenant:* 需至少 tenant_admin
        return permissions.filter { perm ->
            val requiredRank = when {
                perm.startsWith("system:") -> PERMISSION_LEVEL_RANK["system_admin"]
                perm.startsWith("tenant:") -> PERMISSION_LEVEL_RANK["tenant_admin"]
                else -> PERMISSION_LEVEL_RANK["tenant_user"]
            }
            requiredRank == null || requiredRank <= maxRank
        }.toSet()
    }

    /**
     * 决定授予的 scope。
     *
     * delegation 模式：裁剪到 app 允许的 scope（若 app 未声明 allowedScopes 则不裁剪）。
     * impersonation 模式：原样返回请求的 scope。
     */
    private fun resolveGrantedScope(
        requestedScope: String?,
        clientId: String,
        exchangeType: TokenExchangeTypeEnum
    ): String {
        if (requestedScope.isNullOrBlank()) return ""
        if (exchangeType == TokenExchangeTypeEnum.IMPERSONATION) return requestedScope

        // delegation：按 app allowedScopes 裁剪
        val app = applicationRepository.findAppByClientId(clientId)
        val allowedScopes = parseJsonArray(app?.allowedScopes)
        if (allowedScopes.isEmpty()) return requestedScope

        val requested = requestedScope.split(" ").filter { it.isNotBlank() }
        return requested.filter { it in allowedScopes }.joinToString(" ")
    }

    /** 构建失败响应（accessToken 空，无 permissions）。 */
    private fun failureResp(tenantId: Long, clientId: String?, errorCode: String, errorDesc: String): TokenExchangeResp {
        logger.warn("Token exchange failed: tenantId={}, clientId={}, errorCode={}, desc={}", tenantId, clientId, errorCode, errorDesc)
        return TokenExchangeResp(
            accessToken = "",
            expiresIn = 0L,
            scope = "",
            exchangeType = null,
            permissions = emptySet(),
            actorClientId = null
        )
        // 注意：详细的错误信息（errorCode/errorDesc）由 provider 层捕获异常后写入
        // authn_token_exchange_logs 审计表。本服务层只返回空响应表示失败。
    }

    companion object {
        private val OIDC_BASE_SCOPES = setOf("openid", "profile", "email", "address", "phone", "offline_access")
    }
}
