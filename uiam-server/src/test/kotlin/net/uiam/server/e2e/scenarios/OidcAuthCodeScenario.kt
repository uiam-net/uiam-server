package net.uiam.server.e2e.scenarios

import net.uiam.server.e2e.E2eSuite
import net.uiam.server.e2e.bootstrap.E2eBootstrap
import net.uiam.server.e2e.bootstrap.E2eHandles
import net.uiam.server.e2e.bootstrap.PublicAppHandles
import net.uiam.server.e2e.support.E2eHttpClient
import net.uiam.server.e2e.support.E2eJson
import net.uiam.server.e2e.support.E2eJwt
import net.uiam.server.e2e.support.assertProblem
import net.uiam.server.e2e.support.json
import net.uiam.server.e2e.support.text
import tools.jackson.databind.JsonNode
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * S2 无状态 SPA OIDC 授权码 + PKCE 场景（Zero SSR & Zero Cookies）。
 *
 * 公共客户端（token_endpoint_auth_method=none）强制 PKCE + consent：
 * 1. `GET /oidc/authorize` → 302 到 `${portalBaseUrl}/authorize?...` 且零 `Set-Cookie`
 * 2. `POST /v1/authn/flow-instances` 无状态登录拿到 Bearer `access_token`
 * 3. `GET /v1/auth/authorize/params` → `POST /v1/auth/consent` → `POST /v1/auth/authorize` 换取 `code`
 * 4. `POST /oidc/token` 无 secret + `code_verifier` 换 token → JWKS 验签 `id_token`（含完整 claims）
 * 5. `/oidc/userinfo`、`/oidc/introspect`、`/oidc/revoke`、`/oidc/logout` 全链路零 `Set-Cookie`。
 */
class OidcAuthCodeScenario(
    private val http: E2eHttpClient,
    private val json: E2eJson,
    private val jwt: E2eJwt,
    private val boot: E2eBootstrap,
) {
    private val h: E2eHandles get() = boot.handles

    fun authorizationCodeWithPkceIssuesIdTokenSignedByJwks() {
        val verifier = randomBase64Url(VERIFIER_BYTES)
        val challenge = sha256Base64Url(verifier)
        val state = randomBase64Url(STATE_BYTES)
        val nonce = randomBase64Url(NONCE_BYTES)

        // 1. GET /oidc/authorize → 302 到门户 SPA /authorize，零 Set-Cookie
        val authorizeUrl = buildAuthorizeUrl(h.webApp, state, challenge, nonce)
        val gatewayResp = http.get(authorizeUrl).assertNoSetCookie("GET /oidc/authorize")
        assertEquals(302, gatewayResp.status, "GET /oidc/authorize 应 302 到门户 SPA，实际=${gatewayResp.status}, body=${gatewayResp.body}")
        val portalLocation = assertNotNull(gatewayResp.location, "GET /oidc/authorize 302 缺少 Location: ${gatewayResp.body}")
        assertTrue(
            portalLocation.startsWith("$PORTAL_BASE_URL/authorize?"),
            "authorize 302 应指向门户 SPA $PORTAL_BASE_URL/authorize?...，实际=$portalLocation",
        )
        assertEquals(h.webApp.clientId, queryParam(portalLocation, "client_id"), "门户跳转应保留 client_id: $portalLocation")
        assertEquals(state, queryParam(portalLocation, "state"), "门户跳转应保留 state: $portalLocation")
        assertEquals(challenge, queryParam(portalLocation, "code_challenge"), "门户跳转应保留 code_challenge: $portalLocation")
        assertEquals("S256", queryParam(portalLocation, "code_challenge_method"), "门户跳转应保留 code_challenge_method: $portalLocation")
        assertEquals(nonce, queryParam(portalLocation, "nonce"), "门户跳转应保留 nonce: $portalLocation")

        // 2. 无状态 flow 登录取得 Bearer access_token，并切换至 tenantA 默认空间上下文以携带 space_id
        val initialToken = authenticateViaFlow(
            clientId = h.webApp.clientId,
            username = h.tenantA.adminUsername,
            password = h.tenantA.adminPassword,
        )
        val switchResp = http.postJson(
            "/v1/user/context",
            mapOf("tenant_id" to h.tenantA.uuid, "space_id" to h.tenantA.spaceUuid),
            bearer = initialToken,
            headers = mapOf("X-Space-Id" to h.tenantA.spaceUuid),
        ).assertNoSetCookie("POST /v1/user/context")
        assertEquals(200, switchResp.status, "POST /v1/user/context 应 200，实际=${switchResp.status}, body=${switchResp.body}")
        val spaAccessToken = switchResp.json(json).text("access_token")
        assertTrue(spaAccessToken.isNotBlank(), "切换上下文后 access_token 不应为空: ${switchResp.body}")

        // 3. GET /v1/auth/authorize/params → POST /v1/auth/consent → POST /v1/auth/authorize
        val paramsResp = http.get(
            "/v1/auth/authorize/params?client_id=${h.webApp.clientId}&redirect_uri=${encodeUrl(h.webApp.redirectUri)}&scope=openid%20profile%20email",
            bearer = spaAccessToken,
        ).assertNoSetCookie("GET /v1/auth/authorize/params")
        assertEquals(200, paramsResp.status, "GET /v1/auth/authorize/params 应 200，实际=${paramsResp.status}, body=${paramsResp.body}")
        val paramsBody = paramsResp.json(json)
        assertTrue(paramsBody.get("valid")?.booleanValue() == true, "authorize/params valid 应为 true: $paramsBody")
        assertTrue(paramsBody.get("requires_consent")?.booleanValue() == true, "首次授权 requires_consent 应为 true: $paramsBody")

        val consentResp = http.postJson(
            "/v1/auth/consent",
            mapOf(
                "client_id" to h.webApp.clientId,
                "state" to state,
                "scope" to "openid profile email",
                "action" to "approve",
            ),
            bearer = spaAccessToken,
        ).assertNoSetCookie("POST /v1/auth/consent")
        assertEquals(200, consentResp.status, "POST /v1/auth/consent 应 200，实际=${consentResp.status}, body=${consentResp.body}")
        val consentBody = consentResp.json(json)
        assertTrue(consentBody.get("success")?.booleanValue() == true, "consent success 应为 true: $consentBody")
        assertEquals("approved", consentBody.text("status"), "consent status 应为 approved: $consentBody")

        val code = issueCodeStateless(
            client = h.webApp,
            bearer = spaAccessToken,
            state = state,
            challenge = challenge,
            nonce = nonce,
        )

        // 4. POST /oidc/token 公共客户端无 secret + code_verifier 换 token
        val tokenResp = exchangeCode(h.webApp, code, verifier).assertNoSetCookie("POST /oidc/token")
        assertEquals(200, tokenResp.status, "授权码换 token 应 200，实际=${tokenResp.status}, body=${tokenResp.body}")
        val tokenBody = tokenResp.json(json)
        assertEquals("Bearer", tokenBody.text("token_type"), "token_type 应为 Bearer: $tokenBody")
        val accessToken = tokenBody.text("access_token")
        val idToken = tokenBody.text("id_token")
        assertTrue(accessToken.isNotBlank(), "access_token 不应为空: $tokenBody")
        assertTrue(idToken.isNotBlank(), "id_token 不应为空: $tokenBody")

        // 5. id_token：RS256 头 + JWKS 验签 + claims（iss/aud/sub/nonce）；access_token：membership_uuid/user_id/tenant_id
        val idHeader = jwt.header(idToken)
        assertEquals("RS256", idHeader.text("alg"), "id_token alg 应为 RS256: $idHeader")
        assertTrue(idHeader.text("kid").isNotBlank(), "id_token kid 不应为空: $idHeader")
        val jwksResp = http.get("/oidc/jwks").assertNoSetCookie("GET /oidc/jwks")
        assertEquals(200, jwksResp.status, "GET /oidc/jwks 应 200: ${jwksResp.body}")
        assertTrue(
            jwt.verifyRs256(idToken, jwksResp.json(json)),
            "id_token RS256 验签失败（kid=${idHeader.text("kid")}），id_token=$idToken",
        )
        val idClaims = jwt.decode(idToken)
        assertEquals(E2eSuite.baseUrl, idClaims.text("iss"), "id_token iss 应为 issuer（baseUrl），实际 claims: $idClaims")
        assertTrue(audContains(idClaims, h.webApp.clientId), "id_token aud 应包含 clientId=${h.webApp.clientId}，实际 claims: $idClaims")
        assertEquals(nonce, idClaims.text("nonce"), "id_token nonce 应与请求一致: $idClaims")
        assertEquals(h.tenantA.adminUsername, idClaims.text("sub"), "id_token sub 应为 username=${h.tenantA.adminUsername}，实际 claims: $idClaims")

        val accessClaims = jwt.decode(accessToken)
        assertEquals(h.tenantA.adminUsername, accessClaims.text("sub"), "access_token sub 应与 id_token 一致，实际 claims: $accessClaims")
        assertEquals(
            h.tenantA.adminMembershipUuid,
            accessClaims.text("membership_uuid"),
            "access_token membership_uuid 应与 tenantA admin 一致: $accessClaims",
        )
        assertTrue(accessClaims.text("user_id").isNotBlank(), "access_token user_id 不应为空: $accessClaims")
        assertTrue(accessClaims.text("tenant_id").isNotBlank(), "access_token tenant_id 不应为空: $accessClaims")
        assertEquals(h.tenantA.code, accessClaims.text("tenant_code"), "access_token tenant_code 应与 tenantA 一致: $accessClaims")
        assertTrue(accessClaims.text("space_id").isNotBlank(), "access_token space_id 不应为空: $accessClaims")

        // 6. /oidc/userinfo
        val userinfoResp = http.get("/oidc/userinfo", bearer = accessToken).assertNoSetCookie("GET /oidc/userinfo")
        assertEquals(200, userinfoResp.status, "GET /oidc/userinfo 应 200，实际=${userinfoResp.status}, body=${userinfoResp.body}")
        assertEquals(h.tenantA.adminUsername, userinfoResp.json(json).text("sub"), "userinfo sub 应与 id_token 一致: ${userinfoResp.body}")

        // 7. /oidc/introspect（RFC 7662 需机密客户端认证；用 m2mApp 凭证内省）
        val m2mSecret = boot.resetSecret(h.m2mApp)
        val introspectActive = http.postForm(
            "/oidc/introspect",
            form = mapOf("token" to listOf(accessToken)),
            basic = h.m2mApp.clientId to m2mSecret,
        ).assertNoSetCookie("POST /oidc/introspect (active)")
        assertEquals(200, introspectActive.status, "POST /oidc/introspect 应 200，实际=${introspectActive.status}, body=${introspectActive.body}")
        assertTrue(
            introspectActive.json(json).get("active")?.booleanValue() == true,
            "introspect active 应为 true: ${introspectActive.body}",
        )

        // 8. /oidc/revoke（公共客户端无 secret 时 SAS 返回 400 invalid_client，仍须零 Set-Cookie）
        val revokeResp = http.postForm(
            "/oidc/revoke",
            form = mapOf(
                "token" to listOf(accessToken),
                "token_type_hint" to listOf("access_token"),
                "client_id" to listOf(h.webApp.clientId),
            ),
        ).assertNoSetCookie("POST /oidc/revoke")
        assertTrue(
            revokeResp.status in listOf(200, 400),
            "POST /oidc/revoke 应返回 200 或 400，实际=${revokeResp.status}, body=${revokeResp.body}",
        )

        // 9. /oidc/logout 零 Set-Cookie，回跳门户登录页
        val logoutState = randomBase64Url(STATE_BYTES)
        val logoutResp = http.get(
            "/oidc/logout?id_token_hint=${encodeUrl(idToken)}&state=$logoutState",
        ).assertNoSetCookie("GET /oidc/logout")
        assertEquals(302, logoutResp.status, "GET /oidc/logout 应 302，实际=${logoutResp.status}, body=${logoutResp.body}")
        val logoutLocation = assertNotNull(logoutResp.location, "GET /oidc/logout 302 缺少 Location")
        assertTrue(
            logoutLocation.startsWith("$PORTAL_BASE_URL/login"),
            "logout 302 应回跳门户登录页 $PORTAL_BASE_URL/login，实际=$logoutLocation",
        )
    }

    fun wrongCodeVerifierIsRejected() {
        val client = createNegativePublicClient()
        val verifier = randomBase64Url(VERIFIER_BYTES)
        val challenge = sha256Base64Url(verifier)
        val state = randomBase64Url(STATE_BYTES)

        val gatewayResp = http.get(buildAuthorizeUrl(client, state, challenge)).assertNoSetCookie("GET /oidc/authorize (neg)")
        assertEquals(302, gatewayResp.status, "GET /oidc/authorize 应 302，实际=${gatewayResp.status}, body=${gatewayResp.body}")

        val token = authenticateViaFlow(client.clientId, h.tenantA.adminUsername, h.tenantA.adminPassword)
        val consentResp = http.postJson(
            "/v1/auth/consent",
            mapOf("client_id" to client.clientId, "state" to state, "scope" to "openid profile email", "action" to "approve"),
            bearer = token,
        ).assertNoSetCookie("POST /v1/auth/consent (neg)")
        assertEquals(200, consentResp.status, "consent approve 应 200: ${consentResp.body}")

        val code = issueCodeStateless(client, token, state, challenge)
        val tokenResp = exchangeCode(client, code, verifier = randomBase64Url(VERIFIER_BYTES)).assertNoSetCookie("POST /oidc/token (bad verifier)")
        assertEquals(400, tokenResp.status, "错误 code_verifier 应 400，实际=${tokenResp.status}, body=${tokenResp.body}")
        assertEquals(
            "invalid_grant",
            tokenResp.json(json).text("error"),
            "token 端点遵循 RFC 6749 §5.2，错误字段应为 error=invalid_grant，实际 body=${tokenResp.body}",
        )
    }

    fun authorizeWithoutPkceIsRejectedForPublicClient() {
        val authorizeUrl = buildAuthorizeUrl(h.webApp, randomBase64Url(STATE_BYTES), challenge = null)
        val resp = http.get(authorizeUrl).assertNoSetCookie("GET /oidc/authorize (no PKCE)")
        assertEquals(302, resp.status, "公共客户端缺 PKCE 的 authorize 应 302 回客户端，实际=${resp.status}, body=${resp.body}")
        val location = assertNotNull(resp.location, "缺 PKCE 的 authorize 302 缺少 Location: ${resp.body}")
        assertTrue(location.startsWith("${h.webApp.redirectUri}?"), "错误回跳应以 redirect_uri? 开头，实际=$location")
        assertTrue(location.contains("error="), "错误回跳应包含 error=，实际=$location")
    }

    fun authorizeWithoutConsentIsRejectedAndConsentDenyRedirects() {
        val client = createNegativePublicClient(code = CONSENT_DENY_CLIENT_CODE, name = "E2E Web Consent Deny App")
        val verifier = randomBase64Url(VERIFIER_BYTES)
        val challenge = sha256Base64Url(verifier)
        val state = randomBase64Url(STATE_BYTES)

        val token = authenticateViaFlow(client.clientId, h.tenantA.adminUsername, h.tenantA.adminPassword)

        // 未批准 consent 时直接调 POST /v1/auth/authorize → 403 access_denied (problem+json)
        val unconsentedResp = http.postJson(
            "/v1/auth/authorize",
            mapOf(
                "client_id" to client.clientId,
                "redirect_uri" to client.redirectUri,
                "scope" to "openid profile email",
                "state" to state,
                "code_challenge" to challenge,
                "code_challenge_method" to "S256",
            ),
            bearer = token,
        ).assertNoSetCookie("POST /v1/auth/authorize (no consent)")
        unconsentedResp.assertProblem(json, 403, "access_denied", "未完成 consent 直接 authorize")

        // 拒绝 consent → 200 status="denied" 且 redirect_url 含 error=access_denied&state=...
        val denyResp = http.postJson(
            "/v1/auth/consent",
            mapOf(
                "client_id" to client.clientId,
                "state" to state,
                "scope" to "openid profile email",
                "action" to "deny",
                "redirect_uri" to client.redirectUri,
            ),
            bearer = token,
        ).assertNoSetCookie("POST /v1/auth/consent (deny)")
        assertEquals(200, denyResp.status, "consent deny 应 200，实际=${denyResp.status}, body=${denyResp.body}")
        val denyBody = denyResp.json(json)
        assertTrue(denyBody.get("success")?.booleanValue() == true, "consent deny success 应为 true: $denyBody")
        assertEquals("denied", denyBody.text("status"), "consent deny status 应为 denied: $denyBody")
        val redirectUrl = denyBody.text("redirect_url")
        assertTrue(redirectUrl.startsWith("${client.redirectUri}?"), "deny redirect_url 应以 redirect_uri? 开头: $redirectUrl")
        assertEquals("access_denied", queryParam(redirectUrl, "error"), "deny redirect_url 应含 error=access_denied: $redirectUrl")
        assertEquals(state, queryParam(redirectUrl, "state"), "deny redirect_url 应保留 state: $redirectUrl")
    }

    // ==== 步骤辅助（含断言） ====

    private fun authenticateViaFlow(
        clientId: String,
        username: String,
        password: String,
        tenantCode: String? = null,
        headers: Map<String, String> = emptyMap(),
    ): String {
        val startPayload = buildMap<String, Any> {
            put("client_id", clientId)
            if (!tenantCode.isNullOrBlank()) {
                put("tenant_code", tenantCode)
            }
        }
        val startResp = http.postJson("/v1/authn/flow-instances", startPayload, headers = headers)
            .assertNoSetCookie("POST /v1/authn/flow-instances")
        assertEquals(200, startResp.status, "POST /v1/authn/flow-instances 应 200，实际=${startResp.status}, body=${startResp.body}")
        var flow = startResp.json(json)

        val idPayload = buildMap<String, String?> {
            put("identifier", username)
            put("password", password)
            if (!tenantCode.isNullOrBlank()) {
                put("tenant_code", tenantCode)
            }
        }
        flow = submitFlowStage(flow, idPayload, headers)
        if (flow.text("state") == "PENDING" && flow.text("current_stage.stage_type") == "TENANT_SELECTION") {
            flow = submitFlowStage(flow, mapOf("tenant_code" to h.tenantA.code), headers)
        }
        assertEquals("COMPLETED", flow.text("state"), "flow 登录应 COMPLETED ($username): $flow")
        val accessToken = flow.text("result.access_token")
        assertTrue(accessToken.isNotBlank(), "flow 登录 result.access_token 不应为空: $flow")
        return accessToken
    }

    private fun submitFlowStage(
        flow: JsonNode,
        body: Map<String, String?>,
        headers: Map<String, String> = emptyMap(),
    ): JsonNode {
        val flowToken = flow.text("flow_token")
        val bindingUuid = flow.text("current_stage.binding_uuid")
        val resp = http.postJson("/v1/authn/flow-instances/$flowToken/stages/$bindingUuid", body, headers = headers)
            .assertNoSetCookie("POST /v1/authn/flow-instances/.../stages/...")
        assertEquals(200, resp.status, "提交 flow stage 应 200，实际=${resp.status}, body=${resp.body}")
        return resp.json(json)
    }

    private fun issueCodeStateless(
        client: PublicAppHandles,
        bearer: String,
        state: String,
        challenge: String,
        nonce: String? = null,
    ): String {
        val payload = buildMap<String, Any> {
            put("client_id", client.clientId)
            put("redirect_uri", client.redirectUri)
            put("scope", "openid profile email")
            put("state", state)
            put("code_challenge", challenge)
            put("code_challenge_method", "S256")
            if (nonce != null) {
                put("nonce", nonce)
            }
        }
        val resp = http.postJson("/v1/auth/authorize", payload, bearer = bearer)
            .assertNoSetCookie("POST /v1/auth/authorize")
        assertEquals(200, resp.status, "POST /v1/auth/authorize 应 200，实际=${resp.status}, body=${resp.body}")
        val redirectUrl = resp.json(json).text("redirect_url")
        assertEquals(state, queryParam(redirectUrl, "state"), "发码回跳 state 应与发送值一致: $redirectUrl")
        val code = codeFrom(redirectUrl, client)
        assertTrue(code.isNotBlank(), "发码回跳 code 不应为空: $redirectUrl")
        return code
    }

    private fun createNegativePublicClient(code: String = NEG_CLIENT_CODE, name: String = "E2E Web Negative App"): PublicAppHandles {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val resp = http.postJson(
            "/admv1/applications",
            mapOf(
                "code" to code,
                "name" to name,
                "app_type" to "SPA",
                "redirect_uris" to listOf(h.webApp.redirectUri),
                "grant_types" to listOf("authorization_code"),
                "scopes" to listOf("openid", "profile", "email"),
                "token_endpoint_auth_method" to "none",
            ),
            bearer = aliceToken,
            headers = mapOf("X-Space-Id" to h.tenantA.spaceUuid),
        ).assertNoSetCookie("POST /admv1/applications")
        assertEquals(200, resp.status, "POST /admv1/applications（负例公共客户端）应 200: ${resp.body}")
        val body = resp.json(json)
        val clientId = body.text("client_id")
        assertTrue(clientId.isNotBlank(), "负例公共客户端 client_id 不应为空: $body")
        return PublicAppHandles(
            code = code,
            uuid = body.text("id"),
            clientId = clientId,
            redirectUri = h.webApp.redirectUri,
        )
    }

    private fun codeFrom(location: String, client: PublicAppHandles): String {
        assertTrue(location.startsWith("${client.redirectUri}?"), "发码回跳应以 redirect_uri? 开头，实际=$location")
        return assertNotNull(queryParam(location, "code"), "发码回跳缺少 code: $location")
    }

    private fun exchangeCode(client: PublicAppHandles, code: String, verifier: String): E2eHttpClient.Resp =
        http.postForm(
            "/oidc/token",
            form = mapOf(
                "grant_type" to listOf("authorization_code"),
                "code" to listOf(code),
                "redirect_uri" to listOf(client.redirectUri),
                "client_id" to listOf(client.clientId),
                "code_verifier" to listOf(verifier),
            ),
        )

    // ==== 纯函数辅助 ====

    private fun buildAuthorizeUrl(
        client: PublicAppHandles,
        state: String,
        challenge: String?,
        nonce: String? = null,
    ): String = buildString {
        append("/oidc/authorize?response_type=code")
        append("&client_id=").append(client.clientId)
        append("&redirect_uri=").append(encodeUrl(client.redirectUri))
        append("&scope=openid%20profile%20email")
        append("&state=").append(state)
        if (challenge != null) {
            append("&code_challenge=").append(challenge)
            append("&code_challenge_method=S256")
        }
        if (nonce != null) {
            append("&nonce=").append(nonce)
        }
    }

    private fun encodeUrl(value: String): String = URLEncoder.encode(value, StandardCharsets.UTF_8)

    private fun audContains(claims: JsonNode, clientId: String): Boolean {
        val aud = claims.get("aud") ?: return false
        return if (aud.isArray) {
            aud.any { it.isString && it.stringValue() == clientId }
        } else {
            aud.isString && aud.stringValue() == clientId
        }
    }

    private fun queryParam(location: String, name: String): String? =
        location.substringAfter('?', "").split('&')
            .firstOrNull { it.substringBefore('=') == name }
            ?.substringAfter('=', missingDelimiterValue = "")

    private fun randomBase64Url(byteCount: Int): String {
        val bytes = ByteArray(byteCount)
        SecureRandom().nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    private fun sha256Base64Url(value: String): String =
        Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(value.toByteArray(StandardCharsets.US_ASCII)))

    companion object {
        private const val PORTAL_BASE_URL = "http://localhost:3003"
        private const val VERIFIER_BYTES = 64
        private const val STATE_BYTES = 16
        private const val NONCE_BYTES = 16
        private const val NEG_CLIENT_CODE = "e2e-web-neg"
        private const val CONSENT_DENY_CLIENT_CODE = "e2e-web-consent-deny"
    }
}
