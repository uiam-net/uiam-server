package net.uiam.agent.outbound.service

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Value
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm
import org.springframework.security.oauth2.jwt.JwsHeader
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import org.springframework.security.oauth2.jwt.JwtEncoder
import org.springframework.security.oauth2.jwt.JwtEncoderParameters
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.agent.outbound.client.OutboundOAuthHttpClient
import net.uiam.agent.outbound.client.OutboundOAuthHttpException
import net.uiam.agent.outbound.domain.resp.OutboundCredentialPayload
import net.uiam.agent.outbound.domain.resp.OutboundGrantResp
import net.uiam.agent.outbound.domain.resp.OutboundOAuthStartResp
import net.uiam.agent.outbound.repository.OutboundGrantRecord
import net.uiam.agent.outbound.repository.OutboundGrantRepository
import net.uiam.agent.outbound.repository.OutboundProviderRecord
import net.uiam.agent.outbound.repository.OutboundProviderRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.security.SecretEncryptionService
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.Base64
import java.util.UUID

sealed class VaultAcquireResult {
    data class Acquired(val payload: OutboundCredentialPayload) : VaultAcquireResult()
    data class ConsentRequired(
        val authorizeUrl: String,
        val providerCode: String,
        val requiredScopes: List<String>,
        val expiresIn: Long
    ) : VaultAcquireResult()
}

@Service
@Transactional(rollbackFor = [Exception::class])
open class OutboundTokenVaultService(
    private val providerRepository: OutboundProviderRepository,
    private val grantRepository: OutboundGrantRepository,
    private val agentIdentityRepository: AgentIdentityRepository,
    private val stateStore: OutboundOAuthStateStore,
    private val httpClient: OutboundOAuthHttpClient,
    private val secretEncryptionService: SecretEncryptionService,
    private val adminService: OutboundProviderAdminService,
    private val jwtEncoderProvider: ObjectProvider<JwtEncoder>? = null,
    @Value("\${uiam.oauth2.issuer-url:http://localhost:8081}")
    private val issuerUrl: String = "http://localhost:8081",
    // 3LO 对外回调基地址（嵌入式/反代部署需显式公网地址；空白时回退 issuer-url）
    @Value("\${uiam.outbound.public-base-url:}")
    private val outboundPublicBaseUrl: String = ""
) {
    private val logger = LoggerFactory.getLogger(OutboundTokenVaultService::class.java)
    private val secureRandom = SecureRandom()

    open fun startOAuthAuthorize(
        tenantId: Long,
        membershipId: Long,
        providerCode: String,
        agentUuid: String? = null,
        requestedScopes: List<String>? = null,
        redirectUri: String? = null
    ): OutboundOAuthStartResp {
        val provider = providerRepository.findByCode(tenantId, providerCode.trim().lowercase())
            ?: throwError(ErrorCodeEnum.AGENT_OUTBOUND_PROVIDER_NOT_FOUND, "Provider 不存在: $providerCode")
        if (provider.status != 1 || provider.providerType != "OAUTH2_AUTH_CODE") {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "Provider 未启用或非 OAUTH2_AUTH_CODE 模式")
        }
        val authUrl = provider.authorizationUrl?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "Provider 缺少 authorization_url")

        val resolvedAgentId = resolveAgentIdIfRequired(provider, agentUuid)
        validateRedirectUri(provider, redirectUri)

        val stateBytes = ByteArray(32).also(secureRandom::nextBytes)
        val state = Base64.getUrlEncoder().withoutPadding().encodeToString(stateBytes)
        val codeVerifier = if (provider.pkceEnabled) generatePkceVerifier() else null
        val scopes = requestedScopes?.takeIf { it.isNotEmpty() }
            ?: parseStringList(provider.defaultScopes)

        stateStore.save(
            state,
            OutboundOAuthStatePayload(
                tenantId = tenantId,
                membershipId = membershipId,
                providerId = provider.id!!,
                providerCode = provider.code!!,
                agentId = resolvedAgentId,
                codeVerifier = codeVerifier,
                redirectUri = redirectUri,
                requestedScopes = scopes
            )
        )

        val callbackUrl = "${callbackBaseUrl().trimEnd('/')}/v1/outbound-oauth/callback"
        val query = linkedMapOf(
            "response_type" to "code",
            "client_id" to (provider.clientId ?: ""),
            "redirect_uri" to callbackUrl,
            "state" to state
        )
        if (scopes.isNotEmpty()) {
            query["scope"] = scopes.joinToString(" ")
        }
        if (codeVerifier != null) {
            query["code_challenge"] = pkceS256Challenge(codeVerifier)
            query["code_challenge_method"] = "S256"
        }
        val separator = if (authUrl.contains("?")) "&" else "?"
        val encoded = query.entries.joinToString("&") { (k, v) ->
            "${urlEncode(k)}=${urlEncode(v)}"
        }
        return OutboundOAuthStartResp(
            authorizeUrl = "$authUrl$separator$encoded",
            state = state,
            expiresIn = OutboundOAuthStateStore.STATE_TTL_SECONDS
        )
    }

    open fun completeOAuthCallback(
        code: String,
        state: String,
        expectedMembershipId: Long? = null
    ): Pair<OutboundGrantResp, String?> {
        val payload = stateStore.consume(state)
            ?: throwError(ErrorCodeEnum.AGENT_OUTBOUND_STATE_INVALID, "OAuth state 无效或已过期")

        // 浏览器重定向回调不带 JWT/租户头（P0 豁免面），SpaceContextFilter 恢复不出租户，
        // 此处 RequestContext 为空 → tenant-scoped 查询的 andTenantIdIfScoped 退化为无租户
        // 谓词（DETECT_THROW 模式直接 TenantFilterViolationException）。state 是授权发起时
        // 由已认证请求写入的可信绑定，以其 tenantId 恢复租户谓词（载荷不含租户 code，仅设 id）。
        // snapshot/restore 范式照抄 TenantProvisioningService.withTenantContext：finally 恢复
        // 而非 clear()（保留外层请求的 userId/space 状态），provider 查询失败同样不泄漏。
        val snapshot = RequestContext.getSnapshot()
        RequestContext.setTenantId(payload.tenantId)
        try {
            return completeOAuthCallbackBound(code, payload, expectedMembershipId)
        } finally {
            RequestContext.restoreFrom(snapshot)
        }
    }

    private fun completeOAuthCallbackBound(
        code: String,
        payload: OutboundOAuthStatePayload,
        expectedMembershipId: Long?
    ): Pair<OutboundGrantResp, String?> {
        if (expectedMembershipId != null && payload.membershipId != expectedMembershipId) {
            throwError(ErrorCodeEnum.AGENT_OUTBOUND_STATE_INVALID, "OAuth state 不属于当前登录用户")
        }
        val provider = providerRepository.findById(payload.providerId)
            ?: throwError(ErrorCodeEnum.AGENT_OUTBOUND_PROVIDER_NOT_FOUND, "Provider 不存在")
        val tokenUrl = provider.tokenUrl?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "Provider 缺少 token_url")

        val callbackUrl = "${callbackBaseUrl().trimEnd('/')}/v1/outbound-oauth/callback"
        val form = mutableMapOf(
            "grant_type" to "authorization_code",
            "code" to code,
            "redirect_uri" to callbackUrl,
            "client_id" to (provider.clientId ?: "")
        )
        secretEncryptionService.decryptIfEncrypted(provider.clientSecretEncrypted)
            ?.takeIf { it.isNotBlank() }
            ?.let { form["client_secret"] = it }
        payload.codeVerifier?.let { form["code_verifier"] = it }

        val tokenResp = try {
            httpClient.exchangeToken(tokenUrl, form)
        } catch (ex: OutboundOAuthHttpException) {
            logger.warn("3LO 换票失败 provider={} err={}", provider.code, ex.message)
            throwError(ErrorCodeEnum.AGENT_OUTBOUND_TOKEN_EXCHANGE_FAILED, "出站 OAuth 换票失败: ${ex.oauthError ?: ex.message}")
        }

        val now = OffsetDateTime.now(ZoneOffset.UTC)
        val grantedScopes = tokenResp.scope?.split(" ")?.filter { it.isNotBlank() } ?: payload.requestedScopes
        val isPerAgent = provider.grantIsolationMode == "PER_AGENT" && payload.agentId != null
        val agentScopeId = if (isPerAgent) payload.agentId!! else 0L
        val record = OutboundGrantRecord(
            id = grantRepository.nextId(),
            uuid = UuidUtils.generateV7(),
            tenantId = payload.tenantId,
            providerId = provider.id!!,
            membershipId = payload.membershipId,
            agentId = if (isPerAgent) payload.agentId else null,
            agentScopeId = agentScopeId,
            accessTokenEncrypted = secretEncryptionService.encrypt(tokenResp.accessToken),
            refreshTokenEncrypted = tokenResp.refreshToken?.let(secretEncryptionService::encrypt),
            tokenType = tokenResp.tokenType,
            grantedScopes = JacksonUtils.convertJsonStr(grantedScopes),
            expiresAt = tokenResp.expiresIn?.let { now.plusSeconds(it) },
            status = "ACTIVE",
            lastRefreshedAt = now
        )
        grantRepository.upsertGrant(record)
        return adminService.toGrantResp(record) to payload.redirectUri
    }

    open fun listUserGrants(tenantId: Long, membershipId: Long): List<OutboundGrantResp> =
        grantRepository.listByMembership(tenantId, membershipId).map(adminService::toGrantResp)

    open fun revokeUserGrant(tenantId: Long, membershipId: Long, grantUuid: String) {
        val grant = grantRepository.findByUuid(grantUuid)
            ?: throwError(ErrorCodeEnum.AGENT_OUTBOUND_GRANT_NOT_FOUND, "Grant 不存在: $grantUuid")
        if (grant.tenantId != tenantId || grant.membershipId != membershipId) {
            throwError(ErrorCodeEnum.AGENT_OUTBOUND_GRANT_NOT_FOUND, "Grant 不存在: $grantUuid")
        }
        grantRepository.updateStatus(tenantId, grant.id!!, "REVOKED")
        revokeUpstreamAsync(grant)
    }

    /**
     * 运行期取票：按 Provider 模式获取下游可用凭据，临期自动刷新，缺失退化为 CONSENT_REQUIRED。
     */
    open fun acquireCredential(
        tenantId: Long,
        provider: OutboundProviderRecord,
        membershipId: Long,
        membershipUuid: String?,
        agentId: Long?,
        agentUuid: String?,
        requiredScopes: List<String>,
        redirectUri: String?,
        actClaim: Map<*, *>?
    ): VaultAcquireResult {
        return when (provider.providerType) {
            "OAUTH2_CLIENT_CREDENTIALS" -> acquireClientCredentials(provider, requiredScopes)
            "UIAM_TOKEN_EXCHANGE" -> acquireInternalTokenExchange(
                tenantId, provider, membershipId, membershipUuid, requiredScopes, actClaim
            )
            else -> acquireAuthCodeGrant(
                tenantId, provider, membershipId, agentId, agentUuid, requiredScopes, redirectUri
            )
        }
    }

    private fun acquireAuthCodeGrant(
        tenantId: Long,
        provider: OutboundProviderRecord,
        membershipId: Long,
        agentId: Long?,
        agentUuid: String?,
        requiredScopes: List<String>,
        redirectUri: String?
    ): VaultAcquireResult {
        if (provider.grantIsolationMode == "PER_AGENT" && agentId == null) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "PER_AGENT 隔离模式必须提供有效 Agent 身份")
        }
        val scopeId = if (provider.grantIsolationMode == "PER_AGENT") agentId!! else 0L
        val grant = grantRepository.findActiveOrAny(tenantId, provider.id!!, membershipId, scopeId)
        val grantedScopes = grant?.let { parseStringList(it.grantedScopes) } ?: emptyList()
        val missingScopes = requiredScopes.filter { it !in grantedScopes }
        if (grant == null || grant.status != "ACTIVE" || missingScopes.isNotEmpty()) {
            val mergedScopes = (grantedScopes + requiredScopes).distinct()
            val start = startOAuthAuthorize(tenantId, membershipId, provider.code!!, agentUuid, mergedScopes, redirectUri)
            return VaultAcquireResult.ConsentRequired(
                authorizeUrl = start.authorizeUrl,
                providerCode = provider.code!!,
                requiredScopes = mergedScopes,
                expiresIn = start.expiresIn
            )
        }

        val now = OffsetDateTime.now(ZoneOffset.UTC)
        val expiringSoon = grant.expiresAt != null && !grant.expiresAt!!.isAfter(now.plusSeconds(REFRESH_WINDOW_SECONDS))
        if (expiringSoon) {
            val refreshed = tryRefreshGrant(provider, grant)
            if (refreshed != null) {
                grantRepository.touchLastUsed(tenantId, grant.id!!)
                return VaultAcquireResult.Acquired(refreshed)
            }
            val start = startOAuthAuthorize(tenantId, membershipId, provider.code!!, agentUuid, requiredScopes, redirectUri)
            return VaultAcquireResult.ConsentRequired(
                authorizeUrl = start.authorizeUrl,
                providerCode = provider.code!!,
                requiredScopes = requiredScopes,
                expiresIn = start.expiresIn
            )
        }

        val plaintext = secretEncryptionService.decryptIfEncrypted(grant.accessTokenEncrypted) ?: ""
        grantRepository.touchLastUsed(tenantId, grant.id!!)
        return VaultAcquireResult.Acquired(
            OutboundCredentialPayload(
                accessToken = plaintext,
                tokenType = grant.tokenType,
                expiresAt = grant.expiresAt,
                scopes = parseStringList(grant.grantedScopes)
            )
        )
    }

    private fun tryRefreshGrant(provider: OutboundProviderRecord, grant: OutboundGrantRecord): OutboundCredentialPayload? {
        val refreshToken = secretEncryptionService.decryptIfEncrypted(grant.refreshTokenEncrypted)
            ?.takeIf { it.isNotBlank() } ?: run {
            grantRepository.updateStatus(grant.tenantId!!, grant.id!!, "EXPIRED")
            return null
        }
        val tokenUrl = provider.tokenUrl?.takeIf { it.isNotBlank() } ?: return null
        val form = mutableMapOf(
            "grant_type" to "refresh_token",
            "refresh_token" to refreshToken,
            "client_id" to (provider.clientId ?: "")
        )
        secretEncryptionService.decryptIfEncrypted(provider.clientSecretEncrypted)
            ?.takeIf { it.isNotBlank() }
            ?.let { form["client_secret"] = it }

        return try {
            val resp = httpClient.exchangeToken(tokenUrl, form)
            val now = OffsetDateTime.now(ZoneOffset.UTC)
            val scopes = resp.scope?.split(" ")?.filter { it.isNotBlank() } ?: parseStringList(grant.grantedScopes)
            grant.accessTokenEncrypted = secretEncryptionService.encrypt(resp.accessToken)
            resp.refreshToken?.let { grant.refreshTokenEncrypted = secretEncryptionService.encrypt(it) }
            grant.expiresAt = resp.expiresIn?.let { now.plusSeconds(it) }
            grant.grantedScopes = JacksonUtils.convertJsonStr(scopes)
            grant.lastRefreshedAt = now
            grant.status = "ACTIVE"
            grantRepository.upsertGrant(grant)
            OutboundCredentialPayload(
                accessToken = resp.accessToken,
                tokenType = resp.tokenType,
                expiresAt = grant.expiresAt,
                scopes = scopes
            )
        } catch (ex: OutboundOAuthHttpException) {
            if (ex.httpStatus in setOf(400, 401)) {
                grantRepository.updateStatus(grant.tenantId!!, grant.id!!, "EXPIRED")
            }
            logger.warn("Outbound grant refresh failed grantUuid={} err={}", grant.uuid, ex.message)
            null
        }
    }

    private fun acquireClientCredentials(
        provider: OutboundProviderRecord,
        requiredScopes: List<String>
    ): VaultAcquireResult {
        val tokenUrl = provider.tokenUrl?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "Provider 缺少 token_url")
        val form = mutableMapOf(
            "grant_type" to "client_credentials",
            "client_id" to (provider.clientId ?: "")
        )
        secretEncryptionService.decryptIfEncrypted(provider.clientSecretEncrypted)
            ?.takeIf { it.isNotBlank() }
            ?.let { form["client_secret"] = it }
        val scopes = requiredScopes.ifEmpty { parseStringList(provider.defaultScopes) }
        if (scopes.isNotEmpty()) form["scope"] = scopes.joinToString(" ")
        val resp = try {
            httpClient.exchangeToken(tokenUrl, form)
        } catch (ex: OutboundOAuthHttpException) {
            throwError(ErrorCodeEnum.AGENT_OUTBOUND_TOKEN_EXCHANGE_FAILED, "Client credentials 换票失败: ${ex.message}")
        }
        val expiresAt = resp.expiresIn?.let { OffsetDateTime.now(ZoneOffset.UTC).plusSeconds(it) }
        return VaultAcquireResult.Acquired(
            OutboundCredentialPayload(
                accessToken = resp.accessToken,
                tokenType = resp.tokenType,
                expiresAt = expiresAt,
                scopes = resp.scope?.split(" ")?.filter { it.isNotBlank() } ?: scopes
            )
        )
    }

    private fun acquireInternalTokenExchange(
        tenantId: Long,
        provider: OutboundProviderRecord,
        membershipId: Long,
        membershipUuid: String?,
        requiredScopes: List<String>,
        actClaim: Map<*, *>?
    ): VaultAcquireResult {
        val encoder = jwtEncoderProvider?.ifAvailable
            ?: throwError(ErrorCodeEnum.AGENT_OUTBOUND_TOKEN_EXCHANGE_FAILED, "JwtEncoder 不可用")
        val now = Instant.now()
        val exp = now.plusSeconds(INTERNAL_EXCHANGE_TTL_SECONDS)
        val aud = provider.targetAudience?.takeIf { it.isNotBlank() } ?: provider.code ?: "outbound-target"
        val claimsBuilder = JwtClaimsSet.builder()
            .issuer(issuerUrl)
            .subject(membershipUuid ?: membershipId.toString())
            .audience(listOf(aud))
            .issuedAt(now)
            .expiresAt(exp)
            .id(UUID.randomUUID().toString())
            .claim("user_id", membershipId.toString())
            .claim("membership_id", membershipId.toString())
            .claim("tenant_id", tenantId.toString())
        if (!membershipUuid.isNullOrBlank()) claimsBuilder.claim("membership_uuid", membershipUuid)
        RequestContext.getTenantCode()?.takeIf { it.isNotBlank() }?.let { claimsBuilder.claim("tenant_code", it) }
        if (requiredScopes.isNotEmpty()) claimsBuilder.claim("scope", requiredScopes.joinToString(" "))
        if (actClaim != null) claimsBuilder.claim("act", actClaim)

        val jwt = encoder.encode(JwtEncoderParameters.from(JwsHeader.with(SignatureAlgorithm.RS256).build(), claimsBuilder.build()))
        return VaultAcquireResult.Acquired(
            OutboundCredentialPayload(
                accessToken = jwt.tokenValue,
                tokenType = "Bearer",
                expiresAt = OffsetDateTime.ofInstant(exp, ZoneOffset.UTC),
                scopes = requiredScopes
            )
        )
    }

    fun revokeUpstreamAsync(grant: OutboundGrantRecord) {
        val provider = grant.providerId?.let(providerRepository::findById) ?: return
        val revUrl = provider.revocationUrl?.takeIf { it.isNotBlank() } ?: return
        val token = secretEncryptionService.decryptIfEncrypted(grant.refreshTokenEncrypted)
            ?: secretEncryptionService.decryptIfEncrypted(grant.accessTokenEncrypted)
            ?: return
        val form = mutableMapOf("token" to token, "client_id" to (provider.clientId ?: ""))
        secretEncryptionService.decryptIfEncrypted(provider.clientSecretEncrypted)
            ?.takeIf { it.isNotBlank() }
            ?.let { form["client_secret"] = it }
        java.util.concurrent.CompletableFuture.runAsync {
            runCatching { httpClient.revokeToken(revUrl, form) }
                .onFailure { logger.warn("Upstream token revocation failed grantUuid={} err={}", grant.uuid, it.message) }
        }
    }

    private fun resolveAgentIdIfRequired(provider: OutboundProviderRecord, agentUuid: String?): Long? {
        if (provider.grantIsolationMode == "PER_AGENT" && agentUuid.isNullOrBlank()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "PER_AGENT 隔离模式必须指定 agent_uuid")
        }
        return agentUuid?.takeIf { it.isNotBlank() }?.let {
            agentIdentityRepository.findByUuid(it)?.id
                ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "Agent 不存在: $it")
        }
    }

    private fun validateRedirectUri(provider: OutboundProviderRecord, redirectUri: String?) {
        if (redirectUri.isNullOrBlank()) return
        val allowlist = parseStringList(provider.allowedRedirectUris)
        if (allowlist.isEmpty() || redirectUri !in allowlist) {
            throwError(ErrorCodeEnum.AGENT_OUTBOUND_REDIRECT_URI_INVALID, "redirect_uri 不在白名单中")
        }
    }

    private fun generatePkceVerifier(): String {
        val bytes = ByteArray(32).also(secureRandom::nextBytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    private fun pkceS256Challenge(verifier: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(StandardCharsets.US_ASCII))
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }

    private fun parseStringList(json: String?): List<String> =
        json?.takeIf { it.isNotBlank() }?.let { runCatching { JacksonUtils.parseList(it, String::class.java) }.getOrNull() } ?: emptyList()

    private fun urlEncode(value: String): String = URLEncoder.encode(value, StandardCharsets.UTF_8)

    /**
     * 3LO 对外回调基地址：优先 `uiam.outbound.public-base-url`（嵌入式/反代部署的
     * 公网地址，裁剪首尾空白）；未配置时回退 issuer-url，保持既有行为。
     */
    private fun callbackBaseUrl(): String =
        outboundPublicBaseUrl.trim().takeIf { it.isNotEmpty() } ?: issuerUrl

    companion object {
        private const val REFRESH_WINDOW_SECONDS = 60L
        private const val INTERNAL_EXCHANGE_TTL_SECONDS = 900L
    }
}
