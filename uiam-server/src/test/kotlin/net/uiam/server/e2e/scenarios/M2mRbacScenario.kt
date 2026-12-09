package net.uiam.server.e2e.scenarios

import net.uiam.server.e2e.bootstrap.E2eBootstrap
import net.uiam.server.e2e.bootstrap.E2eHandles
import net.uiam.server.e2e.support.E2eHttpClient
import net.uiam.server.e2e.support.E2eJson
import net.uiam.server.e2e.support.E2eJwt
import net.uiam.server.e2e.support.findByCode
import net.uiam.server.e2e.support.json
import net.uiam.server.e2e.support.text
import tools.jackson.databind.JsonNode
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * S3 M2M client_credentials + RBAC 分配角色前后对照（spec §6 S3）。
 *
 * SERVICE 应用经 client_credentials 取机器主体 JWT：断言机器 claims（sub/client_id/azp/
 * principal_type=machine/membership_id/tenant_code/tenant_id）与 introspect active=true。
 * RBAC 前后对照：未分配角色的机器 token 访问受保护端点 403；alice 建角色
 * `e2e-order-consumer`、自建权限 `e2e:order:read` 挂上角色、把角色分配给应用自带的服务账号
 * （username = `sa-<client_id>`）后**重新取 token**（PERM_ 权限在签发时写进 JWT）→ 同端点 200。
 * 受保护端点用 `net.uiam.server.e2e.support.E2eRbacProbeController` 探针（src/test 代外部下游 App2 的
 * `@RequiresPermission` 业务接口，经真实 JWT 验签 + 权限切面）；`/admv1` 前缀租户管理面
 * 另行断言机器主体始终 403（角色门禁边界，自定义业务角色不得越权进入）。
 *
 * 密钥一律经 [boot.resetSecret] 现取——provision 返回的原始密钥不跨用例复用，
 * 两个用例各自轮换共享应用的密钥，任意执行顺序互不依赖（spec D13）。
 */
class M2mRbacScenario(
    private val http: E2eHttpClient,
    private val json: E2eJson,
    private val jwt: E2eJwt,
    private val boot: E2eBootstrap,
) {
    private val h: E2eHandles get() = boot.handles

    fun clientCredentialsTokenCarriesMachineClaims() {
        val token = fetchMachineToken()
        val claims = token.claims
        assertEquals(
            h.m2mApp.clientId,
            claims.text("sub"),
            "client_credentials token sub 应为 clientId=${h.m2mApp.clientId}，实际 claims: $claims",
        )
        assertEquals(
            h.m2mApp.clientId,
            claims.text("client_id"),
            "client_credentials token client_id 应为 clientId，实际 claims: $claims",
        )
        assertTrue(claims.text("azp").isNotBlank(), "client_credentials token azp 不应为空: $claims")
        assertEquals(
            "machine",
            claims.text("principal_type"),
            "机器主体 token principal_type 应为 machine，实际 claims: $claims",
        )
        val membershipId = claims.text("membership_id")
        assertTrue(
            membershipId.isNotBlank() && membershipId.all { it.isDigit() },
            "membership_id 应全为数字（服务账号 membership id），实际='$membershipId'，claims: $claims",
        )
        assertEquals("tenant-a", claims.text("tenant_code"), "token tenant_code 应为 tenant-a，实际 claims: $claims")
        assertTrue(claims.text("tenant_id").isNotBlank(), "token tenant_id 不应为空: $claims")

        // introspect：持有方客户端同源 Basic 认证（复用同一 token 与 secret，凭证一致）
        val introspectResp = http.postForm(
            "/oidc/introspect",
            form = mapOf("token" to listOf(token.accessToken)),
            basic = h.m2mApp.clientId to token.clientSecret,
        )
        assertEquals(200, introspectResp.status, "POST /oidc/introspect 应 200，实际=${introspectResp.status}, body=${introspectResp.body}")
        val active = introspectResp.json(json).get("active")
        assertTrue(
            active != null && active.isBoolean && active.booleanValue(),
            "introspect active 应为 true，实际 body=${introspectResp.body}",
        )
    }

    fun protectedEndpointDeniedUntilRoleAssigned() {
        // token#1：未分配角色
        val token1 = fetchMachineToken()

        // 探针端点（真实 @RequiresPermission 切面）应 403，且错误体为 problem+json（非 404/未注册端点的形状）
        val probeDenied = http.get(PROBE_ORDERS_PATH, bearer = token1.accessToken)
        assertEquals(
            403,
            probeDenied.status,
            "未分配角色的机器 token 访问探针端点应 403，实际=${probeDenied.status}, body=${probeDenied.body}",
        )
        val deniedBody = assertNotNull(
            probeDenied.body,
            "403 应携带 problem+json 错误体（@RequiresPermission 切面拦截），实际为空响应: $probeDenied",
        )
        val deniedProblem = json.parse(deniedBody)
        val deniedCode = deniedProblem.get("code")
        assertTrue(
            deniedCode?.stringValue(null) in setOf("access_denied", "forbidden"),
            "403 错误体应为含 access_denied/forbidden code 的问题体（problem+json），实际 body=$deniedBody",
        )

        // 租户管理面（/admv1/** chain gate）对机器主体始终 403
        val denied = http.get("/admv1/users?page=1&size=1", bearer = token1.accessToken)
        assertEquals(
            403,
            denied.status,
            "未分配角色的机器 token 访问 /admv1/users 应 403，实际=${denied.status}, body=${denied.body}",
        )

        // alice：自建空间权限 e2e:order:read → 201 记 permUuid
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeaders = mapOf("X-Space-Id" to h.tenantA.spaceUuid)
        val createPermResp = http.postJson(
            "/admv1/spaces/permissions",
            mapOf("code" to PERM_CODE, "name" to "E2E Order Read"),
            bearer = aliceToken,
            headers = spaceHeaders,
        )
        assertEquals(
            201,
            createPermResp.status,
            "POST /admv1/spaces/permissions 应 201，实际=${createPermResp.status}, body=${createPermResp.body}",
        )
        val permUuid = createPermResp.json(json).text("id")

        // 空间权限目录应能按 code 查回且 id 一致
        val permsResp = http.get("/admv1/spaces/permissions", bearer = aliceToken, headers = spaceHeaders)
        assertEquals(200, permsResp.status, "GET /admv1/spaces/permissions 应 200: ${permsResp.body}")
        val permission = assertNotNull(
            findByCode(permsResp.json(json), PERM_CODE),
            "空间权限目录应含 $PERM_CODE，实际 body=${permsResp.body}",
        )
        assertEquals(permUuid, permission.text("id"), "目录查回的权限 id 应与创建返回一致: ${permsResp.body}")

        // 建角色 e2e-order-consumer → 201 记 roleUuid
        val createRoleResp = http.postJson(
            "/admv1/roles",
            mapOf("code" to ROLE_CODE, "name" to "E2E Order Consumer"),
            bearer = aliceToken,
            headers = spaceHeaders,
        )
        assertEquals(
            201,
            createRoleResp.status,
            "POST /admv1/roles 应 201，实际=${createRoleResp.status}, body=${createRoleResp.body}",
        )
        val roleUuid = createRoleResp.json(json).text("id")

        // 角色挂权限
        val attachPermResp = http.postJson(
            "/admv1/roles/$roleUuid/permissions",
            mapOf("permission_ids" to listOf(permUuid)),
            bearer = aliceToken,
            headers = spaceHeaders,
        )
        assertTrue(
            attachPermResp.status in 200..299,
            "POST /admv1/roles/$roleUuid/permissions 应 2xx，实际=${attachPermResp.status}, body=${attachPermResp.body}",
        )

        // 定位服务账号（username = sa-<client_id>）→ 记 saUuid
        val saQuery = URLEncoder.encode("sa-${h.m2mApp.clientId}", StandardCharsets.UTF_8)
        val saResp = http.get("/admv1/users?q=$saQuery", bearer = aliceToken, headers = spaceHeaders)
        assertEquals(200, saResp.status, "GET /admv1/users?q=sa-<client_id> 应 200: ${saResp.body}")
        val saBody = saResp.json(json)
        assertEquals(
            "sa-${h.m2mApp.clientId}",
            saBody.text("data.0.username"),
            "服务账号搜索首位应为 sa-<client_id>，实际 body=$saBody",
        )
        val saUuid = saBody.text("data.0.id")

        // 角色分配给服务账号
        val attachUserResp = http.postJson(
            "/admv1/roles/$roleUuid/users",
            mapOf("user_ids" to listOf(saUuid)),
            bearer = aliceToken,
            headers = spaceHeaders,
        )
        assertTrue(
            attachUserResp.status in 200..299,
            "POST /admv1/roles/$roleUuid/users 应 2xx，实际=${attachUserResp.status}, body=${attachUserResp.body}",
        )

        // token#2：分配后重新获取（PERM_ 权限在签发时写进 JWT，旧 token 不会自己长出权限）
        val token2 = fetchMachineToken()

        // 探针端点（真实 @RequiresPermission 切面）分配角色后放行
        val probeAllowed = http.get(PROBE_ORDERS_PATH, bearer = token2.accessToken)
        assertEquals(
            200,
            probeAllowed.status,
            "分配角色后机器 token 访问探针端点应 200，实际=${probeAllowed.status}, body=${probeAllowed.body}",
        )
        val orders = probeAllowed.json(json).get("orders")
        assertTrue(
            orders != null && orders.isArray && orders.size() == 1,
            "探针端点 orders 应为长度 1 的数组，实际 body=${probeAllowed.body}",
        )
        assertEquals("order-1", orders.text("0"), "orders[0] 应为 order-1，实际 body=${probeAllowed.body}")

        // 自定义业务角色不能越权进入租户管理面（/admv1/** 角色门禁边界）
        val stillDenied = http.get("/admv1/users?page=1&size=1", bearer = token2.accessToken)
        assertEquals(
            403,
            stillDenied.status,
            "分配自定义角色后机器 token 访问 /admv1/users 仍应 403（租户管理面角色门禁），实际=${stillDenied.status}, body=${stillDenied.body}",
        )
    }

    // ==== 步骤辅助（含断言） ====

    /** client_credentials 现取 token 的产物：原始 access_token（introspect 用）、对应 secret 与解码 claims。 */
    private data class MachineToken(val accessToken: String, val clientSecret: String, val claims: JsonNode)

    /**
     * `POST /oidc/token` Basic + `grant_type=client_credentials&scope=openid`；
     * 密钥一律经 [boot.resetSecret] 现取（不依赖 provision 原始密钥），断言 200 与 access_token 非空。
     */
    private fun fetchMachineToken(): MachineToken {
        val secret = boot.resetSecret(h.m2mApp)
        val resp = http.postForm(
            "/oidc/token",
            form = mapOf(
                "grant_type" to listOf("client_credentials"),
                "scope" to listOf("openid"),
            ),
            basic = h.m2mApp.clientId to secret,
        )
        assertEquals(200, resp.status, "POST /oidc/token（client_credentials）应 200，实际=${resp.status}, body=${resp.body}")
        val body = resp.json(json)
        val accessToken = body.text("access_token")
        assertTrue(accessToken.isNotBlank(), "access_token 不应为空: $body")
        return MachineToken(accessToken, secret, jwt.decode(accessToken))
    }

    companion object {
        private const val ROLE_CODE = "e2e-order-consumer"
        private const val PERM_CODE = "e2e:order:read"
        private const val PROBE_ORDERS_PATH = "/v1/user/e2e-probe/orders"
    }
}
