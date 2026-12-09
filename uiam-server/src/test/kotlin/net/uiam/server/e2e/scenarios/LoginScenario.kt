package net.uiam.server.e2e.scenarios

import net.uiam.server.e2e.bootstrap.E2eBootstrap
import net.uiam.server.e2e.bootstrap.E2eHandles
import net.uiam.server.e2e.support.E2eHttpClient
import net.uiam.server.e2e.support.E2eJson
import net.uiam.server.e2e.support.E2eJwt
import net.uiam.server.e2e.support.json
import net.uiam.server.e2e.support.problemCode
import net.uiam.server.e2e.support.text
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * S1 账密登录场景（spec §6 S1）：认证 flow 引擎主线 + password grant / refresh 辅线。
 */
class LoginScenario(
    private val http: E2eHttpClient,
    private val json: E2eJson,
    private val jwt: E2eJwt,
    private val boot: E2eBootstrap,
) {
    private val h: E2eHandles get() = boot.handles

    fun passwordLoginCompletesWithJwt() {
        val flow = boot.startFlow()
        assertEquals("PENDING", flow.text("state"), "初始 flow 状态应为 PENDING: $flow")
        assertEquals("IDENTIFICATION", flow.text("current_stage.stage_type"), "初始 stage 应为 IDENTIFICATION: $flow")
        assertTrue(flow.text("current_stage.binding_uuid").isNotBlank(), "binding_uuid 不应为空: $flow")

        val completed = boot.submitStage(
            flow,
            mapOf(
                "identifier" to h.tenantA.adminUsername,
                "password" to h.tenantA.adminPassword,
            ),
        )
        assertEquals("COMPLETED", completed.text("state"), "提交正确凭据后状态应为 COMPLETED: $completed")
        val accessToken = completed.text("result.access_token")
        val refreshToken = completed.text("result.refresh_token")
        assertTrue(accessToken.isNotBlank(), "access_token 不应为空: $completed")
        assertTrue(refreshToken.isNotBlank(), "refresh_token 不应为空: $completed")
        assertEquals("alice", completed.text("result.user.username"), "result.user.username 不匹配: $completed")
        assertEquals("tenant-a", completed.text("result.user.tenant_code"), "result.user.tenant_code 不匹配: $completed")
        assertEquals(h.tenantA.uuid, completed.text("result.user.tenant_id"), "result.user.tenant_id 不匹配: $completed")

        val claims = jwt.decode(accessToken)
        assertEquals("tenant-a", claims.text("tenant_code"), "JWT tenant_code 不匹配，实际 claims: $claims")
        assertTrue(claims.text("sub").isNotBlank(), "JWT sub 为空，实际 claims: $claims")
        assertTrue(claims.text("tenant_id").isNotBlank(), "JWT tenant_id 为空，实际 claims: $claims")
        assertTrue(claims.text("user_id").isNotBlank(), "JWT user_id 为空，实际 claims: $claims")
        val membershipId = claims.text("membership_id")
        assertTrue(membershipId.isNotBlank(), "JWT membership_id 为空，实际 claims: $claims")
        assertTrue(membershipId.all { it.isDigit() }, "JWT membership_id 应全为数字，实际值=$membershipId, claims=$claims")

        val meResp = http.get("/v1/auth/me", bearer = accessToken)
        assertEquals(200, meResp.status, "GET /v1/auth/me 失败: ${meResp.body}")
        val meBody = meResp.json(json)
        assertEquals("alice", meBody.text("username"), "/v1/auth/me username 不匹配: $meBody")
        assertEquals("tenant-a", meBody.text("tenant_code"), "/v1/auth/me tenant_code 不匹配: $meBody")
    }

    fun wrongPasswordIsRejectedWithoutToken() {
        val flow = boot.startFlow()
        val resp = boot.submitStageRaw(
            flow,
            mapOf(
                "identifier" to E2eBootstrap.NEG_PWD_USER,
                "password" to "Wrong#Password!999",
            ),
        )
        assertEquals(400, resp.status, "错密应返回 400，实际=${resp.status}, body=${resp.body}")
        val contentType = resp.headers.firstValue("Content-Type").orElse("")
        assertTrue(
            contentType.contains("application/problem+json", ignoreCase = true),
            "Content-Type 应包含 application/problem+json，实际=$contentType, body=${resp.body}",
        )
        assertEquals("invalid_credentials", resp.problemCode(json), "错误码应为 invalid_credentials，实际 body=${resp.body}")
        assertFalse(resp.body.orEmpty().contains("access_token"), "错密响应不应包含 access_token: ${resp.body}")
    }

    fun wrongPasswordOnDedicatedIdentityLeavesAliceUsable() {
        val flow = boot.startFlow()
        val negResp = boot.submitStageRaw(
            flow,
            mapOf(
                "identifier" to E2eBootstrap.NEG_PWD_USER,
                "password" to "Wrong#Password!888",
            ),
        )
        assertEquals(400, negResp.status, "专用负例账号错密应被拒绝: ${negResp.body}")

        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        assertTrue(aliceToken.isNotBlank(), "alice 登录应成功并返回非空 token")
    }

    fun passwordGrantIssuesTokenAndRejectsBadSecret() {
        val secret = boot.resetSecret(h.m2mApp)

        val tokenResp = http.postForm(
            "/oidc/token",
            form = mapOf(
                "grant_type" to listOf("password"),
                "username" to listOf(h.tenantA.adminUsername),
                "password" to listOf(h.tenantA.adminPassword),
                "tenant_code" to listOf(h.tenantA.code),
                "scope" to listOf("openid"),
            ),
            basic = h.m2mApp.clientId to secret,
        )
        assertEquals(200, tokenResp.status, "password grant 应返回 200，实际=${tokenResp.status}, body=${tokenResp.body}")
        val tokenBody = tokenResp.json(json)
        assertEquals("Bearer", tokenBody.text("token_type"), "token_type 应为 Bearer: $tokenBody")
        val accessToken = tokenBody.text("access_token")
        val refreshToken = tokenBody.text("refresh_token")
        assertTrue(accessToken.isNotBlank(), "password grant access_token 不应为空: $tokenBody")
        assertTrue(refreshToken.isNotBlank(), "password grant refresh_token 不应为空: $tokenBody")

        val claims = jwt.decode(accessToken)
        assertEquals("tenant-a", claims.text("tenant_code"), "password grant JWT tenant_code 不匹配，实际 claims: $claims")

        val refreshResp = http.postForm(
            "/oidc/token",
            form = mapOf(
                "grant_type" to listOf("refresh_token"),
                "refresh_token" to listOf(refreshToken),
            ),
            basic = h.m2mApp.clientId to secret,
        )
        assertEquals(200, refreshResp.status, "refresh_token grant 应返回 200，实际=${refreshResp.status}, body=${refreshResp.body}")
        val refreshedAccessToken = refreshResp.json(json).text("access_token")
        assertTrue(refreshedAccessToken.isNotBlank(), "刷新后 access_token 不应为空: ${refreshResp.body}")
        assertNotEquals(accessToken, refreshedAccessToken, "刷新后的 access_token 应与旧值不同")

        val badSecretResp = http.postForm(
            "/oidc/token",
            form = mapOf(
                "grant_type" to listOf("password"),
                "username" to listOf(h.tenantA.adminUsername),
                "password" to listOf(h.tenantA.adminPassword),
                "tenant_code" to listOf(h.tenantA.code),
                "scope" to listOf("openid"),
            ),
            basic = h.m2mApp.clientId to "bad-client-secret-value",
        )
        assertEquals(401, badSecretResp.status, "错误 client_secret 应返回 401，实际=${badSecretResp.status}, body=${badSecretResp.body}")
        assertEquals("invalid_client", badSecretResp.json(json).text("error"), "错误 client_secret 应返回 invalid_client，实际 body=${badSecretResp.body}")
    }
}
