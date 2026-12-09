package net.uiam.authn.controller.user

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.slf4j.LoggerFactory
import org.springframework.security.authentication.AnonymousAuthenticationToken
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.authority.FactorGrantedAuthority
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.domain.OidcUserPrincipal
import net.uiam.authn.domain.req.AuthorizeReq
import net.uiam.authn.domain.req.ConsentProcessCommand
import net.uiam.authn.domain.resp.AuthorizeParamsResp
import net.uiam.authn.domain.resp.AuthorizeResp
import net.uiam.authn.domain.resp.ConsentProcessResp
import net.uiam.authn.domain.resp.ScopeInfoResp
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.security.TenantStatusGuard
import net.uiam.core.service.security.TenantSuspendedException
import net.uiam.protocol.oidc.config.OAuth2Properties
import net.uiam.protocol.oidc.config.ResourceIndicators
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.Principal
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64

/**
 * 无状态 SPA Authorize 控制器
 *
 * 面向终端用户 Portal SPA（auth.uiam.net）的无状态 OIDC 授权端点（Zero SSR & Zero Cookies）：
 * - `GET  /v1/auth/authorize/validate` — 公开预检（供 `prompt=none` 未登录回跳校验）
 * - `GET  /v1/auth/authorize/params`   — 鉴权参数校验与 consent 状态查询（按 `membership_uuid` 隔离）
 * - `POST /v1/auth/consent`            — 记录用户同意或构造经过校验的 `access_denied` 回跳 URL
 * - `POST /v1/auth/authorize`          — 校验 PKCE/consent/租户边界并持久化完整 SAS `OAuth2Authorization`
 */
@Tag(name = "🔐 用户授权", description = "SPA 单点登录授权接口")
@RestController
@RequestMapping("/v1/auth")
class AuthorizeController(
    private val jwtDecoder: JwtDecoder,
    private val registeredClientRepository: RegisteredClientRepository,
    private val authorizationService: OAuth2AuthorizationService,
    private val authorizationConsentService: OAuth2AuthorizationConsentService,
    private val tenantStatusGuard: TenantStatusGuard,
    private val oauth2Properties: OAuth2Properties = OAuth2Properties(),
    private val membershipRepository: MembershipRepository? = null,
    private val tokenBlacklistService: ITokenBlacklistService? = null,
) {

    private val logger = LoggerFactory.getLogger(AuthorizeController::class.java)
    private val secureRandom = SecureRandom()

    companion object {
        private const val BEARER_PREFIX = "Bearer "
        private const val SETTING_TENANT_ID = "uiam.tenant_id"
        private const val SETTING_CROSS_TENANT = "uiam.cross_tenant"
        private const val PKCE_METHOD_S256 = "S256"
        private const val AUTHORIZATION_CODE_BYTES = 32
    }

    private data class ResolvedHumanSubject(
        val principal: OidcUserPrincipal,
        val authorities: List<GrantedAuthority>,
        val details: LinkedHashMap<String, Any>,
    )

    /**
     * 公开预检（`prompt=none` 未携带本地 Bearer token 时校验证明 client_id/redirect_uri/scope 合法性）
     */
    @Operation(summary = "authorize 公开预检", description = "未登录 prompt=none 前置校验 client_id/redirect_uri/scope")
    @GetMapping("/authorize/validate")
    fun validateAuthorize(
        @RequestParam("client_id") clientId: String,
        @RequestParam("redirect_uri") redirectUri: String,
        @RequestParam("scope", required = false) scope: String? = null,
    ): AuthorizeParamsResp {
        if (clientId.isBlank()) {
            return AuthorizeParamsResp(valid = false, requiresConsent = false, error = "client_id 不能为空")
        }
        if (redirectUri.isBlank()) {
            return AuthorizeParamsResp(valid = false, requiresConsent = false, error = "redirect_uri 不能为空")
        }

        val registeredClient = registeredClientRepository.findByClientId(clientId)
            ?: return AuthorizeParamsResp(valid = false, requiresConsent = false, error = "应用不存在: $clientId")

        val clientTenantId = clientTenantIdOf(registeredClient)
        if (clientTenantId != null) {
            try {
                tenantStatusGuard.requireActive(clientTenantId)
            } catch (_: TenantSuspendedException) {
                return AuthorizeParamsResp(
                    valid = false,
                    requiresConsent = false,
                    error = "应用所属租户已停用或过期"
                )
            }
        }

        if (!registeredClient.authorizationGrantTypes.contains(AuthorizationGrantType.AUTHORIZATION_CODE)) {
            return AuthorizeParamsResp(
                valid = false,
                requiresConsent = false,
                error = "应用不支持 authorization_code 授权模式"
            )
        }

        if (!registeredClient.redirectUris.contains(redirectUri)) {
            return AuthorizeParamsResp(valid = false, requiresConsent = false, error = "redirect_uri 不合法")
        }

        if (scope != null) {
            val requestedScopes = parseScopes(scope)
            if (requestedScopes.isEmpty() || !registeredClient.scopes.containsAll(requestedScopes)) {
                return AuthorizeParamsResp(valid = false, requiresConsent = false, error = "请求的 scope 不合法")
            }
        }

        return AuthorizeParamsResp(
            valid = true,
            appName = registeredClient.clientName,
            appType = registeredClient.clientAuthenticationMethods.firstOrNull()?.value,
            spaceId = null,
            requiresConsent = false,
            scopes = emptyList(),
            approvedScopes = emptyList(),
        )
    }

    /**
     * 验证 authorize 请求参数，返回应用信息和按 `membership_uuid` 隔离的 consent 状态
     */
    @Operation(summary = "authorize 参数验证", description = "验证 client_id/redirect_uri/scope，获取应用信息与授权同意状态")
    @GetMapping("/authorize/params")
    fun authorizeParams(
        @RequestParam("client_id") clientId: String,
        @RequestParam("redirect_uri") redirectUri: String,
        @RequestParam("scope", required = false) scope: String? = null,
        @RequestHeader("Authorization", required = false) authorization: String? = null,
    ): AuthorizeParamsResp {
        val subject = resolveAuthenticatedHumanSubject(authorization)

        val registeredClient = registeredClientRepository.findByClientId(clientId)
            ?: return AuthorizeParamsResp(valid = false, error = "应用不存在: $clientId")

        enforceClientTenantAndBoundary(registeredClient, subject.principal)

        if (!registeredClient.authorizationGrantTypes.contains(AuthorizationGrantType.AUTHORIZATION_CODE)) {
            return AuthorizeParamsResp(valid = false, error = "应用不支持 authorization_code 授权模式")
        }

        if (!registeredClient.redirectUris.contains(redirectUri)) {
            return AuthorizeParamsResp(valid = false, error = "redirect_uri 不合法")
        }

        val requestedScopes = if (scope != null) {
            val parsed = parseScopes(scope)
            if (parsed.isEmpty() || !registeredClient.scopes.containsAll(parsed)) {
                return AuthorizeParamsResp(valid = false, error = "请求的 scope 不合法")
            }
            parsed
        } else {
            null
        }

        val existingConsent = authorizationConsentService.findById(
            registeredClient.id,
            subject.principal.membershipUuid
        )
        val approvedScopes = existingConsent?.scopes?.toSortedSet() ?: emptySet()
        val requireConsent = registeredClient.clientSettings.isRequireAuthorizationConsent
        val requiresConsent = when {
            !requireConsent -> false
            requestedScopes != null -> (requestedScopes - approvedScopes).isNotEmpty()
            else -> approvedScopes.isEmpty()
        }

        val displayScopes = requestedScopes ?: registeredClient.scopes
        val scopeDetails = displayScopes.map { scopeName ->
            ScopeInfoResp(
                name = scopeName,
                displayName = getScopeDisplayName(scopeName),
                description = getScopeDescription(scopeName)
            )
        }

        return AuthorizeParamsResp(
            valid = true,
            appName = registeredClient.clientName,
            appType = registeredClient.clientAuthenticationMethods.firstOrNull()?.value,
            spaceId = subject.principal.spaceId,
            requiresConsent = requiresConsent,
            scopes = scopeDetails,
            approvedScopes = approvedScopes.toList(),
        )
    }

    /**
     * 记录用户对应用的授权同意或处理拒绝动作
     */
    @Operation(summary = "consent", description = "记录用户对应用的授权同意或拒绝")
    @PostMapping("/consent")
    fun consent(
        @RequestHeader("Authorization", required = false) authorization: String? = null,
        @Valid @RequestBody command: ConsentProcessCommand,
    ): ConsentProcessResp {
        val subject = resolveAuthenticatedHumanSubject(authorization)

        val registeredClient = registeredClientRepository.findByClientId(command.clientId)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "应用不存在: ${command.clientId}")

        enforceClientTenantAndBoundary(registeredClient, subject.principal)

        val validatedRedirectUri = command.redirectUri?.takeIf { it.isNotBlank() }?.also { uri ->
            if (!registeredClient.redirectUris.contains(uri)) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "redirect_uri 不合法")
            }
        }

        if (command.action != "approve") {
            val denyUrl = validatedRedirectUri?.let { uri ->
                val params = buildList {
                    add(OAuth2ParameterNames.ERROR to "access_denied")
                    command.state?.takeIf { it.isNotBlank() }?.let { add(OAuth2ParameterNames.STATE to it) }
                }
                appendQueryParams(uri, params)
            }
            return ConsentProcessResp(
                success = true,
                status = "denied",
                redirectUrl = denyUrl,
            )
        }

        val newScopes = parseScopes(command.scope)
        if (!registeredClient.scopes.containsAll(newScopes)) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "请求的 scope 不合法")
        }

        val existingConsent = authorizationConsentService.findById(
            registeredClient.id,
            subject.principal.membershipUuid
        )
        val existingScopes = existingConsent?.scopes ?: emptySet()
        val allScopes = existingScopes + newScopes
        if (allScopes.isEmpty()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "至少需要选择一个授权范围")
        }

        val consentBuilder = existingConsent?.let { OAuth2AuthorizationConsent.from(it) }
            ?: OAuth2AuthorizationConsent.withId(registeredClient.id, subject.principal.membershipUuid)
        newScopes.forEach { scopeName -> consentBuilder.scope(scopeName) }
        authorizationConsentService.save(consentBuilder.build())

        logger.info(
            "Consent saved: membershipUuid={}, clientId={}, scopes={}",
            subject.principal.membershipUuid, command.clientId, allScopes
        )
        return ConsentProcessResp(
            success = true,
            status = "approved",
            redirectUrl = null,
        )
    }

    /**
     * SPA 用 Bearer access_token 换取目标应用的 authorization_code
     */
    @Operation(summary = "authorize", description = "用 access_token 换取 authorization_code")
    @PostMapping("/authorize")
    fun authorize(
        @RequestHeader("Authorization", required = false) authorization: String? = null,
        @Valid @RequestBody request: AuthorizeReq,
    ): AuthorizeResp {
        val subject = resolveAuthenticatedHumanSubject(authorization)
        val principal = subject.principal

        logger.info(
            "SPA authorize: clientId={}, membershipUuid={}, username={}",
            request.clientId, principal.membershipUuid, principal.username
        )

        val registeredClient = registeredClientRepository.findByClientId(request.clientId)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "应用不存在: ${request.clientId}")

        enforceClientTenantAndBoundary(registeredClient, principal)

        if (!registeredClient.authorizationGrantTypes.contains(AuthorizationGrantType.AUTHORIZATION_CODE)) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "应用不支持 authorization_code 授权模式")
        }

        if (!registeredClient.redirectUris.contains(request.redirectUri)) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "redirect_uri 不合法")
        }

        val requestedScopes = parseScopes(request.scope)
        if (requestedScopes.isEmpty()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "scope 不能为空")
        }
        if (!registeredClient.scopes.containsAll(requestedScopes)) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "请求的 scope 不合法")
        }

        validatePkce(registeredClient, request)

        if (registeredClient.clientSettings.isRequireAuthorizationConsent) {
            val existingConsent = authorizationConsentService.findById(
                registeredClient.id,
                principal.membershipUuid
            )
            val approvedScopes = existingConsent?.scopes ?: emptySet()
            val missingScopes = requestedScopes - approvedScopes
            if (missingScopes.isNotEmpty()) {
                logger.info("Authorize requires consent: missing={}", missingScopes)
                throwError(ErrorCodeEnum.ACCESS_DENIED, "CONSENT_REQUIRED")
            }
        }

        val codeValue = generateAuthorizationCode()
        val now = Instant.now()
        val codeTtl = registeredClient.tokenSettings.authorizationCodeTimeToLive
        val issuerBase = oauth2Properties.issuerUrl.trimEnd('/')

        val additionalParams = LinkedHashMap<String, Any>().apply {
            request.codeChallenge?.takeIf { it.isNotBlank() }?.let { challenge ->
                put(PkceParameterNames.CODE_CHALLENGE, challenge)
                put(
                    PkceParameterNames.CODE_CHALLENGE_METHOD,
                    request.codeChallengeMethod?.takeIf { it.isNotBlank() } ?: PKCE_METHOD_S256
                )
            }
            request.nonce?.takeIf { it.isNotBlank() }?.let { put(OidcParameterNames.NONCE, it) }
            request.resource?.takeIf { it.isNotBlank() }?.let { put(ResourceIndicators.REQUEST_PARAM, it) }
        }

        val authorizationRequest = OAuth2AuthorizationRequest.authorizationCode()
            .authorizationUri("$issuerBase/oidc/authorize")
            .clientId(registeredClient.clientId)
            .redirectUri(request.redirectUri)
            .scopes(requestedScopes)
            .apply {
                request.state?.takeIf { it.isNotBlank() }?.let { state(it) }
                if (additionalParams.isNotEmpty()) {
                    additionalParameters(additionalParams)
                }
            }
            .build()

        val principalAuthentication = UsernamePasswordAuthenticationToken.authenticated(
            principal,
            null,
            subject.authorities
        ).apply {
            details = subject.details
        }

        val authzBuilder = OAuth2Authorization.withRegisteredClient(registeredClient)
            .principalName(principal.membershipUuid)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorizedScopes(requestedScopes)
            .attribute(Principal::class.java.name, principalAuthentication)
            .attribute(OAuth2AuthorizationRequest::class.java.name, authorizationRequest)
            .token(OAuth2AuthorizationCode(codeValue, now, now.plus(codeTtl)))

        request.resource?.takeIf { it.isNotBlank() }?.let { rawResource ->
            val parsedResources = ResourceIndicators.parse(listOf(rawResource))
            if (parsedResources.isNotEmpty()) {
                authzBuilder.attribute(ResourceIndicators.ATTR_RESOURCE, ArrayList(parsedResources))
            }
        }

        authorizationService.save(authzBuilder.build())

        val redirectUrl = appendQueryParams(
            request.redirectUri,
            buildList {
                add(OAuth2ParameterNames.CODE to codeValue)
                request.state?.takeIf { it.isNotBlank() }?.let { add(OAuth2ParameterNames.STATE to it) }
            }
        )

        logger.info("Authorize success: code issued for clientId={}, membershipUuid={}", request.clientId, principal.membershipUuid)
        return AuthorizeResp(redirectUrl = redirectUrl)
    }

    // ========== 私有方法 ==========

    private fun resolveAuthenticatedHumanSubject(authorizationHeader: String?): ResolvedHumanSubject {
        val contextAuth = SecurityContextHolder.getContext().authentication
        if (contextAuth != null && contextAuth.isAuthenticated && contextAuth !is AnonymousAuthenticationToken) {
            return when {
                contextAuth is JwtAuthenticationToken ->
                    resolveFromJwt(contextAuth.token, contextAuth.authorities)
                contextAuth.principal is Jwt ->
                    resolveFromJwt(contextAuth.principal as Jwt, contextAuth.authorities)
                contextAuth.principal is OidcUserPrincipal ->
                    resolveFromOidcPrincipal(contextAuth.principal as OidcUserPrincipal, contextAuth.details, contextAuth.authorities)
                else ->
                    throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "需要有效的用户 JWT 认证")
            }
        }

        val token = extractBearerToken(authorizationHeader)
        val jwt = try {
            jwtDecoder.decode(token)
        } catch (_: JwtException) {
            throwError(ErrorCodeEnum.TOKEN_INVALID, "令牌无效或已过期")
        }

        val jti = jwt.id ?: claimString(jwt, "jti")
        if (jti != null && tokenBlacklistService?.isBlacklisted(jti) == true) {
            throwError(ErrorCodeEnum.TOKEN_REVOKED, "令牌已被撤销")
        }

        return resolveFromJwt(jwt, emptyList())
    }

    private fun resolveFromOidcPrincipal(
        oidcPrincipal: OidcUserPrincipal,
        rawDetails: Any?,
        sourceAuthorities: Collection<GrantedAuthority>,
    ): ResolvedHumanSubject {
        val rawMap = rawDetails as? Map<*, *>
        val principalType = rawMap?.get("principal_type")?.toString()?.takeIf { it.isNotBlank() }
        val externalFlag = rawMap?.get("external_execution")
        val isExternal = externalFlag == true ||
            externalFlag?.toString()?.equals("true", ignoreCase = true) == true
        if (isExternal || (principalType != null && principalType != "user")) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "机器或外部执行主体不允许发起用户授权")
        }

        oidcPrincipal.tenantId?.toLongOrNull()?.let { tid ->
            requireTenantActive(tid, "用户所属租户已停用或过期")
        }

        val authorities = normalizeAuthorities(sourceAuthorities, Instant.now())
        val details = LinkedHashMap<String, Any>().apply {
            rawMap?.forEach { (k, v) ->
                if (k != null && v != null) put(k.toString(), v)
            }
            put("user_id", oidcPrincipal.userId)
            put("membership_id", oidcPrincipal.userId)
            put("membership_uuid", oidcPrincipal.membershipUuid)
            oidcPrincipal.tenantId?.let { put("tenant_id", it) }
            if (oidcPrincipal.tenantCode.isNotBlank()) put("tenant_code", oidcPrincipal.tenantCode)
            oidcPrincipal.spaceId?.let { put("space_id", it) }
        }
        return ResolvedHumanSubject(oidcPrincipal, authorities, details)
    }

    private fun resolveFromJwt(
        jwt: Jwt,
        sourceAuthorities: Collection<GrantedAuthority>,
    ): ResolvedHumanSubject {
        val principalType = claimString(jwt, "principal_type")
        val externalFlag = jwt.claims["external_execution"]
        val isExternal = externalFlag == true ||
            externalFlag?.toString()?.equals("true", ignoreCase = true) == true
        if (isExternal || (principalType != null && principalType != "user")) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "机器或外部执行主体不允许发起用户授权")
        }

        val userId = claimString(jwt, "user_id")
            ?: run {
                if (claimString(jwt, "membership_id") != null) {
                    throwError(ErrorCodeEnum.ACCESS_DENIED, "非人类主体不允许发起用户授权")
                }
                throwError(ErrorCodeEnum.TOKEN_INVALID, "Token 中缺少用户标识")
            }

        var membershipUuid = claimString(jwt, "membership_uuid")
        var username = claimString(jwt, "username")
            ?: claimString(jwt, "preferred_username")
            ?: jwt.subject?.takeIf { it.isNotBlank() }

        if (membershipUuid == null || username == null) {
            val membership = userId.toLongOrNull()?.let { id ->
                membershipRepository?.let { repo ->
                    runWithoutTenantFilter { repo.findMembershipById(id) }
                }
            }
            if (membershipUuid == null) {
                membershipUuid = membership?.uuid?.takeIf { it.isNotBlank() }
            }
            if (username == null) {
                username = membership?.username?.takeIf { it.isNotBlank() }
            }
        }

        if (membershipUuid.isNullOrBlank()) {
            throwError(ErrorCodeEnum.TOKEN_INVALID, "Token 缺少成员关系 UUID")
        }
        if (username.isNullOrBlank()) {
            throwError(ErrorCodeEnum.TOKEN_INVALID, "Token 中缺少用户名")
        }

        val tenantId = claimString(jwt, "tenant_id")
        tenantId?.toLongOrNull()?.let { tid ->
            requireTenantActive(tid, "用户所属租户已停用或过期")
        }

        val tenantCode = claimString(jwt, "tenant_code") ?: ""
        val spaceId = claimString(jwt, "space_id")
        val spaceCode = claimString(jwt, "space_code")
        val tier = claimString(jwt, "tier")
        val openid = claimString(jwt, "openid")
        val unionid = claimString(jwt, "unionid")
        val identityUuid = claimString(jwt, "identity_uuid")
        val phone = claimString(jwt, "phone")
        val email = claimString(jwt, "email")

        val authorities = normalizeAuthorities(sourceAuthorities, jwt.issuedAt ?: Instant.now())

        val principal = OidcUserPrincipal(
            userId = userId,
            membershipUuid = membershipUuid,
            tenantId = tenantId,
            tenantCode = tenantCode,
            spaceId = spaceId,
            username = username,
            authorities = authorities,
            phone = phone,
            email = email,
        )

        val details = LinkedHashMap<String, Any>().apply {
            put("user_id", userId)
            put("membership_id", userId)
            put("membership_uuid", membershipUuid)
            tenantId?.let { put("tenant_id", it) }
            if (tenantCode.isNotBlank()) put("tenant_code", tenantCode)
            spaceId?.let { put("space_id", it) }
            spaceCode?.let { put("space_code", it) }
            tier?.let { put("tier", it) }
            openid?.let { put("openid", it) }
            unionid?.let { put("unionid", it) }
            identityUuid?.let { put("identity_uuid", it) }
        }

        return ResolvedHumanSubject(principal, authorities, details)
    }

    private fun enforceClientTenantAndBoundary(
        registeredClient: RegisteredClient,
        principal: OidcUserPrincipal,
    ) {
        val clientTenantId = clientTenantIdOf(registeredClient)
        if (clientTenantId != null) {
            requireTenantActive(clientTenantId, "应用所属租户已停用或过期")
        }

        val isCrossTenant = registeredClient.clientSettings.getSetting<Boolean>(SETTING_CROSS_TENANT) == true
        val userTenantId = principal.tenantId?.toLongOrNull()
        if (!isCrossTenant && clientTenantId != null && userTenantId != clientTenantId) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "跨租户访问未授权")
        }
    }

    private fun validatePkce(registeredClient: RegisteredClient, request: AuthorizeReq) {
        val requireProofKey = registeredClient.clientSettings.isRequireProofKey
        val challenge = request.codeChallenge?.takeIf { it.isNotBlank() }
        if (requireProofKey && challenge == null) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "该应用要求提供 PKCE code_challenge")
        }
        if (challenge != null) {
            val method = request.codeChallengeMethod?.takeIf { it.isNotBlank() }
            if (requireProofKey && method != PKCE_METHOD_S256) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "仅支持 S256 PKCE 校验方法")
            }
            if (!requireProofKey && method != null && method != PKCE_METHOD_S256) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "仅支持 S256 PKCE 校验方法")
            }
        }
    }

    private fun requireTenantActive(tenantId: Long, message: String) {
        try {
            tenantStatusGuard.requireActive(tenantId)
        } catch (_: TenantSuspendedException) {
            throwError(ErrorCodeEnum.TENANT_DISABLED, message)
        }
    }

    private fun clientTenantIdOf(registeredClient: RegisteredClient): Long? =
        registeredClient.clientSettings.getSetting<Any>(SETTING_TENANT_ID)
            ?.let { raw ->
                when (raw) {
                    is Number -> raw.toLong()
                    else -> raw.toString().toLongOrNull()
                }
            }

    private fun extractBearerToken(authorizationHeader: String?): String {
        if (authorizationHeader.isNullOrBlank()) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "未认证")
        }
        if (!authorizationHeader.startsWith(BEARER_PREFIX)) {
            throwError(ErrorCodeEnum.TOKEN_INVALID, "Authorization header 格式错误")
        }
        val token = authorizationHeader.substring(BEARER_PREFIX.length).trim()
        if (token.isEmpty() || token.equals("undefined", ignoreCase = true) || token.equals("null", ignoreCase = true)) {
            throwError(ErrorCodeEnum.TOKEN_INVALID, "Authorization header 缺少有效令牌")
        }
        return token
    }

    private fun claimString(jwt: Jwt, key: String): String? =
        jwt.claims[key]?.toString()?.takeIf { it.isNotBlank() }

    private fun normalizeAuthorities(
        sourceAuthorities: Collection<GrantedAuthority>,
        issuedAt: Instant,
    ): ArrayList<GrantedAuthority> {
        val result = ArrayList<GrantedAuthority>()
        if (sourceAuthorities.isEmpty()) {
            result.add(SimpleGrantedAuthority("ROLE_USER"))
        } else {
            result.addAll(sourceAuthorities)
        }
        if (result.none { it is FactorGrantedAuthority }) {
            result.add(
                FactorGrantedAuthority
                    .withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
                    .issuedAt(issuedAt)
                    .build()
            )
        }
        return result
    }

    private fun parseScopes(scope: String?): Set<String> =
        scope?.split(" ")?.filter { it.isNotBlank() }?.toSet() ?: emptySet()

    private fun generateAuthorizationCode(): String {
        val bytes = ByteArray(AUTHORIZATION_CODE_BYTES)
        secureRandom.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    private fun appendQueryParams(baseUri: String, params: List<Pair<String, String>>): String {
        if (params.isEmpty()) return baseUri
        val separator = if (baseUri.contains("?")) "&" else "?"
        val query = params.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, StandardCharsets.UTF_8)}=${URLEncoder.encode(v, StandardCharsets.UTF_8)}"
        }
        return "$baseUri$separator$query"
    }

    private fun getScopeDisplayName(scope: String): String = when (scope) {
        "openid" -> "OpenID Connect"
        "profile" -> "个人资料"
        "email" -> "邮箱地址"
        "phone" -> "手机号码"
        "address" -> "地址信息"
        "offline_access" -> "离线访问"
        else -> scope.replaceFirstChar { it.uppercase() }
    }

    private fun getScopeDescription(scope: String): String = when (scope) {
        "openid" -> "允许应用使用 OpenID Connect 协议验证您的身份"
        "profile" -> "访问您的基本个人资料信息（姓名、昵称、头像等）"
        "email" -> "访问您的邮箱地址"
        "phone" -> "访问您的手机号码"
        "address" -> "访问您的地址信息"
        "offline_access" -> "在您离线时访问您的数据（通过刷新令牌）"
        else -> "访问 $scope 相关的信息"
    }
}
