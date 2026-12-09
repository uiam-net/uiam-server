package net.uiam.server.e2e.bootstrap

import net.uiam.server.e2e.support.E2eHttpClient
import net.uiam.server.e2e.support.E2eJson
import net.uiam.server.e2e.support.json
import net.uiam.server.e2e.support.text
import tools.jackson.databind.JsonNode
import kotlin.test.assertEquals
import kotlin.test.assertTrue

data class TenantHandles(
    val code: String,
    val uuid: String,
    val spaceUuid: String,
    val adminUsername: String,
    val adminPassword: String,
    val adminMembershipUuid: String,
)

data class AppHandles(
    val code: String,
    val uuid: String,
    val clientId: String,
    val clientSecret: String,
)

data class PublicAppHandles(
    val code: String,
    val uuid: String,
    val clientId: String,
    val redirectUri: String,
)

data class E2eHandles(
    val superAdminToken: String,
    val tenantA: TenantHandles,
    val tenantB: TenantHandles,
    val m2mApp: AppHandles,
    val tenantBApp: AppHandles,
    val webApp: PublicAppHandles,
    val userPasswords: Map<String, String>,
)

/**
 * S0 环境引导（spec §6 S0 / D2）：全程走公开 HTTP API 完成初始化与基础租户/应用/专用身份装配。
 */
class E2eBootstrap(
    private val http: E2eHttpClient,
    private val json: E2eJson,
) {
    private var _handles: E2eHandles? = null

    val handles: E2eHandles
        get() = _handles ?: error("E2eBootstrap.run() 尚未执行")

    fun run(): E2eBootstrap {
        // 1. 确认空库未初始化
        val statusResp = http.get("/sysv1/system/status")
        assertEquals(200, statusResp.status, "GET /sysv1/system/status 失败: ${statusResp.body}")
        requireFreshSystem(statusResp.json(json))

        // 2. 系统初始化
        val initResp = http.postJson(
            "/sysv1/system/init",
            mapOf(
                "admin_username" to ADMIN_USERNAME,
                "admin_password" to ADMIN_PASSWORD,
                "admin_email" to ADMIN_EMAIL,
                "admin_name" to "E2E Super Admin",
            ),
        )
        assertEquals(200, initResp.status, "POST /sysv1/system/init 失败: ${initResp.body}")

        // 3. 超管登录
        val superAdminToken = login(ADMIN_USERNAME, ADMIN_PASSWORD)

        // 4. 双租户 provision
        val (tenantA, m2mApp) = provisionTenant(
            superAdminToken = superAdminToken,
            code = "tenant-a",
            name = "Tenant A",
            adminUsername = "alice",
            adminPassword = ALICE_PASSWORD,
            adminEmail = "alice@tenant-a.local",
            adminDisplayName = "Alice",
            appCode = "e2e-m2m-app",
            appSpec = mapOf(
                "code" to "e2e-m2m-app",
                "name" to "E2E M2M App",
                "app_type" to "SERVICE",
                "grant_types" to listOf("client_credentials", "password", "refresh_token"),
                "scopes" to listOf("openid", "profile"),
            ),
        )
        val (tenantB, tenantBApp) = provisionTenant(
            superAdminToken = superAdminToken,
            code = "tenant-b",
            name = "Tenant B",
            adminUsername = "bob",
            adminPassword = BOB_PASSWORD,
            adminEmail = "bob@tenant-b.local",
            adminDisplayName = "Bob",
            appCode = "e2e-b-app",
            appSpec = mapOf(
                "code" to "e2e-b-app",
                "name" to "E2E B App",
                "app_type" to "SERVICE",
            ),
        )

        // 5. alice 登录并创建公共客户端（SPA + token_endpoint_auth_method=none）
        val aliceToken = login(tenantA.adminUsername, tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to tenantA.spaceUuid)
        val webAppResp = http.postJson(
            "/admv1/applications",
            mapOf(
                "code" to "e2e-web-app",
                "name" to "E2E Web App",
                "app_type" to "SPA",
                "redirect_uris" to listOf(WEB_REDIRECT_URI),
                "grant_types" to listOf("authorization_code", "refresh_token"),
                "scopes" to listOf("openid", "profile", "email"),
                "token_endpoint_auth_method" to "none",
            ),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(200, webAppResp.status, "POST /admv1/applications 失败: ${webAppResp.body}")
        val webAppBody = webAppResp.json(json)
        val webAppUuid = webAppBody.text("id")
        val webAppClientId = webAppBody.text("client_id")
        assertTrue(webAppUuid.isNotBlank(), "webApp id 为空: $webAppBody")
        assertTrue(webAppClientId.isNotBlank(), "webApp client_id 为空: $webAppBody")
        val webApp = PublicAppHandles(
            code = "e2e-web-app",
            uuid = webAppUuid,
            clientId = webAppClientId,
            redirectUri = WEB_REDIRECT_URI,
        )

        // 6. 批量创建专用身份（spec D9 / §13：neg-pwd、mfa-user）
        val batchResp = http.postJson(
            "/admv1/users/batch",
            mapOf(
                "users" to listOf(
                    mapOf(
                        "username" to NEG_PWD_USER,
                        "external_id" to "e2e-$NEG_PWD_USER",
                        "password" to USER_PASSWORD,
                        "display_name" to "E2E Negative Password User",
                    ),
                    mapOf(
                        "username" to MFA_USER,
                        "external_id" to "e2e-$MFA_USER",
                        "password" to USER_PASSWORD,
                        "display_name" to "E2E MFA User",
                    ),
                ),
            ),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(200, batchResp.status, "POST /admv1/users/batch 失败: ${batchResp.body}")
        val batchBody = batchResp.json(json)
        assertEquals(2, batchBody.text("created").toInt(), "批量建号 created 应为 2: $batchBody")
        assertEquals(0, batchBody.text("failed").toInt(), "批量建号 failed 应为 0: $batchBody")

        _handles = E2eHandles(
            superAdminToken = superAdminToken,
            tenantA = tenantA,
            tenantB = tenantB,
            m2mApp = m2mApp,
            tenantBApp = tenantBApp,
            webApp = webApp,
            userPasswords = mapOf(
                "alice" to ALICE_PASSWORD,
                "bob" to BOB_PASSWORD,
                NEG_PWD_USER to USER_PASSWORD,
                MFA_USER to USER_PASSWORD,
            ),
        )
        return this
    }

    fun startFlow(): JsonNode {
        val resp = http.postJson("/v1/authn/flow-instances", emptyMap<String, Any>())
        assertEquals(200, resp.status, "POST /v1/authn/flow-instances 失败: ${resp.body}")
        return resp.json(json)
    }

    fun submitStage(flow: JsonNode, body: Map<String, String?>): JsonNode {
        val resp = submitStageRaw(flow, body)
        assertEquals(200, resp.status, "提交 stage 失败 (${resp.status}): ${resp.body}")
        return resp.json(json)
    }

    fun submitStageRaw(flow: JsonNode, body: Map<String, String?>): E2eHttpClient.Resp {
        val flowToken = flow.text("flow_token")
        val bindingUuid = flow.text("current_stage.binding_uuid")
        return http.postJson("/v1/authn/flow-instances/$flowToken/stages/$bindingUuid", body)
    }

    fun login(username: String, password: String): String {
        val flow = startFlow()
        val completed = submitStage(
            flow,
            mapOf(
                "identifier" to username,
                "password" to password,
            ),
        )
        assertEquals("COMPLETED", completed.text("state"), "登录未完成 ($username): $completed")
        val accessToken = completed.text("result.access_token")
        assertTrue(accessToken.isNotBlank(), "登录返回空 access_token ($username): $completed")
        return accessToken
    }

    /**
     * 在指定租户现建一个不带管理角色的普通成员并登录，返回其 access token。
     * 供"普通成员访问他人资源 / 管理面被拒"类负例使用（S6 同租户竞争者、S7 错误契约 403）。
     */
    fun provisionMember(tenant: TenantHandles, username: String, displayName: String): String {
        val adminToken = login(tenant.adminUsername, tenant.adminPassword)
        val resp = http.postJson(
            "/admv1/users/batch",
            mapOf(
                "users" to listOf(
                    mapOf(
                        "username" to username,
                        "external_id" to "e2e-$username",
                        "password" to USER_PASSWORD,
                        "display_name" to displayName,
                    ),
                ),
            ),
            bearer = adminToken,
            headers = mapOf("X-Space-Id" to tenant.spaceUuid),
        )
        assertEquals(200, resp.status, "批量建号（$username）应成功，实际=${resp.status} body=${resp.body}")
        return login(username, USER_PASSWORD)
    }

    /**
     * 重置指定应用密钥并返回新明文（供 S1 与 S3 共用，避免跨组依赖 provision 原始密钥）。
     */
    fun resetSecret(app: AppHandles): String {
        val aliceToken = login(handles.tenantA.adminUsername, handles.tenantA.adminPassword)
        val resp = http.postJson(
            "/admv1/applications/${app.uuid}/reset-secret",
            body = null,
            bearer = aliceToken,
            headers = mapOf("X-Space-Id" to handles.tenantA.spaceUuid),
        )
        assertTrue(resp.status in 200..299, "POST /admv1/applications/${app.uuid}/reset-secret 失败 (${resp.status}): ${resp.body}")
        val body = resp.json(json)
        val secret = body.text("client_secret")
        assertTrue(secret.isNotBlank(), "reset-secret 返回空 client_secret: $body")
        return secret
    }

    private fun provisionTenant(
        superAdminToken: String,
        code: String,
        name: String,
        adminUsername: String,
        adminPassword: String,
        adminEmail: String,
        adminDisplayName: String,
        appCode: String,
        appSpec: Map<String, Any>,
    ): Pair<TenantHandles, AppHandles> {
        val resp = http.postJson(
            "/sysv1/tenants/provision",
            mapOf(
                "code" to code,
                "name" to name,
                "admin" to mapOf(
                    "mode" to "NEW",
                    "username" to adminUsername,
                    "password" to adminPassword,
                    "email" to adminEmail,
                    "display_name" to adminDisplayName,
                ),
                "spaces" to listOf(
                    mapOf("code" to "default", "name" to "Default", "mode" to "eiam", "tier" to "tenant"),
                ),
                "applications" to listOf(appSpec),
            ),
            bearer = superAdminToken,
        )
        assertEquals(200, resp.status, "POST /sysv1/tenants/provision ($code) 失败: ${resp.body}")
        val body = resp.json(json)
        val tenantUuid = body.text("tenant.uuid")
        val spaceUuid = body.text("spaces.0.uuid")
        val adminMembershipUuid = body.text("admin.membership_uuid")
        val appUuid = body.text("applications.0.uuid")
        val clientId = body.text("applications.0.client_id")
        val clientSecret = body.text("applications.0.client_secret")

        assertTrue(tenantUuid.isNotBlank(), "provision ($code) tenant.uuid 为空: $body")
        assertTrue(spaceUuid.isNotBlank(), "provision ($code) spaces[0].uuid 为空: $body")
        assertTrue(adminMembershipUuid.isNotBlank(), "provision ($code) admin.membership_uuid 为空: $body")
        assertTrue(appUuid.isNotBlank(), "provision ($code) applications[0].uuid 为空: $body")
        assertTrue(clientId.isNotBlank(), "provision ($code) applications[0].client_id 为空: $body")
        assertTrue(clientSecret.isNotBlank(), "provision ($code) applications[0].client_secret 为空: $body")

        val tenantHandles = TenantHandles(
            code = code,
            uuid = tenantUuid,
            spaceUuid = spaceUuid,
            adminUsername = adminUsername,
            adminPassword = adminPassword,
            adminMembershipUuid = adminMembershipUuid,
        )
        val appHandles = AppHandles(
            code = appCode,
            uuid = appUuid,
            clientId = clientId,
            clientSecret = clientSecret,
        )
        return tenantHandles to appHandles
    }

    companion object {
        const val ADMIN_USERNAME = "e2e-admin"
        const val ADMIN_EMAIL = "e2e-admin@uiam.local"
        const val ADMIN_PASSWORD = "E2eAdmin#2026!x"
        const val ALICE_PASSWORD = "TenantA#Passw0rd!"
        const val BOB_PASSWORD = "TenantB#Passw0rd!"
        const val USER_PASSWORD = "E2eUser#Passw0rd!"
        const val NEG_PWD_USER = "neg-pwd"
        const val MFA_USER = "mfa-user"
        const val WEB_REDIRECT_URI = "https://e2e.client/callback"

        fun requireFreshSystem(status: JsonNode) {
            val initialized = status.get("initialized")
            if (initialized != null && initialized.isBoolean && initialized.booleanValue()) {
                throw IllegalStateException("E2E 需要空库：系统已初始化，请用 scripts/run-e2e.sh 重建环境")
            }
        }
    }
}
