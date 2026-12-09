package net.uiam.server.e2e.scenarios

import net.uiam.server.e2e.E2eEnv
import net.uiam.server.e2e.bootstrap.E2eBootstrap
import net.uiam.server.e2e.bootstrap.E2eHandles
import net.uiam.server.e2e.support.E2eHttpClient
import net.uiam.server.e2e.support.E2eJson
import net.uiam.server.e2e.support.E2eJwt
import net.uiam.server.e2e.support.assertProblem
import net.uiam.server.e2e.support.json
import net.uiam.server.e2e.support.text
import net.uiam.server.e2e.support.problemCode
import tools.jackson.databind.JsonNode
import java.sql.DriverManager
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * S4 多租户 / 空间隔离场景（spec §6 S4）。
 *
 * 覆盖四条安全边界：
 * 1. 跨租户 `X-Space-Id` 请求头被拦截：403 + problem+json `code == "tenant_mismatch"` + SECURITY 审计落库；
 * 2. 双向用户列表隔离：tenant-a 查 `q=bob` 不见 bob，tenant-b 查 `q=alice` 不见 alice；
 * 3. 跨租户资源按 UUID 直查防枚举：alice 查 tenant-b 的应用返回 404；
 * 4. 匿名访问受保护端点 `/v1/auth/me` 返回 401。
 *
 * 每个用例独立通过 [boot.login] 取新 token，不依赖执行顺序。
 *
 * 套件发现记录：[otherTenantResourceIsNotFound]（R14）与 [crossTenantSpaceHeaderIsRejected]（R15）
 * 曾以严格断言保留为产品红灯，已修复并转绿，断言保持不变作为回归保护（E2E 回归保护）。
 */
class TenantIsolationScenario(
    private val http: E2eHttpClient,
    private val json: E2eJson,
    @Suppress("unused")
    private val jwt: E2eJwt,
    private val boot: E2eBootstrap,
) {
    private val h: E2eHandles get() = boot.handles

    /**
     * 跨租户 `X-Space-Id` 应返回 403 `application/problem+json`（`code == "tenant_mismatch"`），
     * 并落一条 `TENANT_MISMATCH` SECURITY 审计。
     *
     * 回归保护（R15）：`SpaceContextFilter` 先于 DispatcherServlet，其抛出的 `TenantMismatchException`
     * 曾逃逸到容器 `/error` 返回 500 且跳过 SECURITY 审计；现委托 MVC 异常解析器走统一错误出口。
     */
    fun crossTenantSpaceHeaderIsRejected() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val auditsBefore = countTenantMismatchAudits()
        val resp = http.get(
            "/admv1/users?page=1&size=10",
            bearer = aliceToken,
            headers = mapOf("X-Space-Id" to h.tenantB.spaceUuid),
        )
        assertEquals(
            403,
            resp.status,
            "跨租户 X-Space-Id 请求应返回 403，实际=${resp.status}, body=${resp.body}",
        )
        val contentType = resp.headers.firstValue("Content-Type").orElse("")
        assertTrue(
            contentType.contains("application/problem+json", ignoreCase = true),
            "403 响应 Content-Type 应包含 application/problem+json，实际=$contentType, body=${resp.body}",
        )
        assertEquals(
            "tenant_mismatch",
            resp.problemCode(json),
            "跨租户 X-Space-Id 响应 problemCode 应为 tenant_mismatch，实际 body=${resp.body}",
        )

        // R15 的另一半：审计经 saveAsync 异步落库，有界轮询直到本 URL 上新增一行（只读 SELECT COUNT）。
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        var auditsAfter = auditsBefore
        while (auditsAfter <= auditsBefore && System.nanoTime() < deadline) {
            Thread.sleep(100)
            auditsAfter = countTenantMismatchAudits()
        }
        assertEquals(
            auditsBefore + 1,
            auditsAfter,
            "跨租户 X-Space-Id 被拒后应新增一条 TENANT_MISMATCH SECURITY 审计（sys_logs），before=$auditsBefore after=$auditsAfter",
        )
    }

    /**
     * R8a：用别租户的 uuid 声明 `X-Tenant-Id` 同样被拒。
     *
     * `X-Tenant-Id` 的官方形态是租户 uuid；`SpaceContextFilter` 此前只按数字解析，uuid 落 null 被静默
     * 忽略——alice 带 tenant-b 的租户 uuid 请求 `/admv1/users` 得到 200（在 JWT 自己的租户里执行），
     * 跨租户声明既不报错也不生效。现按 uuid 解析后与 JWT 租户比对，不一致即 403 `tenant_mismatch` + 审计；
     * 带本租户 uuid 不受影响。
     */
    fun crossTenantUuidTenantHeaderIsRejected() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val auditsBefore = countTenantMismatchAudits()

        http.get("/admv1/users?page=1&size=10", bearer = aliceToken, headers = mapOf("X-Tenant-Id" to h.tenantB.uuid))
            .assertProblem(json, 403, "tenant_mismatch", "用别租户 uuid 声明 X-Tenant-Id")

        val ownUuid = http.get("/admv1/users?page=1&size=1", bearer = aliceToken, headers = mapOf("X-Tenant-Id" to h.tenantA.uuid))
        assertEquals(200, ownUuid.status, "带本租户 uuid 的 X-Tenant-Id 应照常 200，实际=${ownUuid.status}, body=${ownUuid.body}")

        // 审计经 saveAsync 异步落库，有界轮询直到本 URL 上新增一行（只读 SELECT COUNT）
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        var auditsAfter = auditsBefore
        while (auditsAfter <= auditsBefore && System.nanoTime() < deadline) {
            Thread.sleep(100)
            auditsAfter = countTenantMismatchAudits()
        }
        assertEquals(
            auditsBefore + 1,
            auditsAfter,
            "uuid 形态的跨租户声明被拒后应新增一条 TENANT_MISMATCH SECURITY 审计（sys_logs），before=$auditsBefore after=$auditsAfter",
        )
    }

    fun tenantListingExcludesOtherTenantUsers() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val aliceResp = http.get("/admv1/users?q=bob", bearer = aliceToken)
        assertEquals(
            200,
            aliceResp.status,
            "alice 查询 /admv1/users?q=bob 应返回 200，实际=${aliceResp.status}, body=${aliceResp.body}",
        )
        val aliceBody = aliceResp.json(json)
        val aliceData = requireDataArray(aliceBody, "alice 查询 q=bob")
        assertFalse(
            containsUsername(aliceData, "bob"),
            "tenant-a 用户列表不应包含 tenant-b 的 bob，实际 body=$aliceBody",
        )

        val bobToken = boot.login("bob", h.tenantB.adminPassword)
        val bobResp = http.get("/admv1/users?q=alice", bearer = bobToken)
        assertEquals(
            200,
            bobResp.status,
            "bob 查询 /admv1/users?q=alice 应返回 200，实际=${bobResp.status}, body=${bobResp.body}",
        )
        val bobBody = bobResp.json(json)
        val bobData = requireDataArray(bobBody, "bob 查询 q=alice")
        assertFalse(
            containsUsername(bobData, "alice"),
            "tenant-b 用户列表不应包含 tenant-a 的 alice，实际 body=$bobBody",
        )
    }

    /**
     * 跨租户按 UUID 直查应用应返回 404（防跨租户资源枚举）。
     *
     * 回归保护（R14）：`OAuth2ManagementController.requireOwnedApplication` 曾抛裸 `IllegalArgumentException`
     * 落入统一错误出口的 500 兜底；现以 `client_not_found` 业务异常出 404，与"不存在"对外不可区分。
     */
    fun otherTenantResourceIsNotFound() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val resp = http.get("/admv1/applications/${h.tenantBApp.uuid}", bearer = aliceToken)
        assertEquals(
            404,
            resp.status,
            "alice 跨租户直查 tenant-b 应用 ${h.tenantBApp.uuid} 应返回 404，实际=${resp.status}, body=${resp.body}",
        )
    }

    /**
     * 组织接口的租户守卫（R20）：Resp 的 tenantId 是 uuid，控制器曾拿它与上下文的数字租户 id
     * 比对，永远不等——租户管理员读本租户的组织也 403 `tenant_mismatch`。现：本租户 200；
     * 他租户的组织与不存在同码同形（404 `organization_not_found`）。
     */
    fun tenantAdminReadsOwnOrganizationAndOtherTenantOrganizationIsNotFound() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val aliceHeaders = mapOf("X-Space-Id" to h.tenantA.spaceUuid)
        val createResp = http.postJson(
            "/admv1/organizations",
            mapOf("tenant_id" to h.tenantA.uuid, "type" to "department", "code" to "e2e-tenant-a-org", "name" to "E2E Tenant A Org"),
            bearer = aliceToken,
            headers = aliceHeaders,
        )
        assertEquals(201, createResp.status, "alice 创建组织应 201，实际=${createResp.status} body=${createResp.body}")
        val orgUuid = createResp.json(json).text("id")

        val own = http.get("/admv1/organizations/$orgUuid", bearer = aliceToken, headers = aliceHeaders)
        assertEquals(200, own.status, "租户管理员读本租户的组织应 200，实际=${own.status} body=${own.body}")

        val bobToken = boot.login(h.tenantB.adminUsername, h.tenantB.adminPassword)
        val bobHeaders = mapOf("X-Space-Id" to h.tenantB.spaceUuid)
        val foreign = http.get("/admv1/organizations/$orgUuid", bearer = bobToken, headers = bobHeaders)
        val missing = http.get(
            "/admv1/organizations/00000000-0000-7000-8000-000000000000",
            bearer = bobToken,
            headers = bobHeaders,
        )
        foreign.assertProblem(json, 404, "organization_not_found", "他租户的组织")
        // 与不存在同码同形
        assertEquals(missing.status, foreign.status, "他租户组织与不存在的状态码应一致")
        assertEquals(missing.json(json).text("code"), foreign.json(json).text("code"), "业务码应一致")
        assertEquals(missing.json(json).text("detail"), foreign.json(json).text("detail"), "文案应一致")
    }

    fun missingTokenIsUnauthorized() {
        val resp = http.get("/v1/auth/me")
        assertEquals(
            401,
            resp.status,
            "不带 Authorization 访问 /v1/auth/me 应返回 401，实际=${resp.status}, body=${resp.body}",
        )
    }

    /**
     * R12a：space_admin 不得列出全租户用户。
     *
     * /admv1 前缀的过滤链规则放行 space_admin（管理自己空间的资源），而 `GET /admv1/users` 是租户级
     * 跨空间接口；此前没有权限码门禁，持有 space_admin 角色的成员可以直接列出整个租户的用户。
     * 现由 `@RequiresPermission("tenant:user:list")` 拒绝：space_admin 的权限集只有 space 类别。
     *
     * 构造方式：在 tenant-a 建一个 code=space_admin 的角色（角色代码按租户唯一，与 tenant-0 的内置
     * 模板不冲突）分配给普通成员——其 JWT 带 ROLE_space_admin，能过链规则，量到的才是权限门禁的
     * 403，而不是链层的 403。同一接口对租户管理员仍应 200，证明门禁没有挡掉合法调用方。
     */
    fun spaceAdminCannotListTenantUsers() {
        val adminToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeaders = mapOf("X-Space-Id" to h.tenantA.spaceUuid)
        boot.provisionMember(h.tenantA, "e2e-space-admin", "E2E Space Admin")
        fun loginSpaceAdmin() = boot.login("e2e-space-admin", E2eBootstrap.USER_PASSWORD)
        val memberUuid = http.get("/v1/auth/me", bearer = loginSpaceAdmin()).json(json).text("id")

        val roleResp = http.postJson(
            "/admv1/roles",
            mapOf("code" to "space_admin", "name" to "E2E Space Admin"),
            bearer = adminToken,
            headers = spaceHeaders,
        )
        assertEquals(201, roleResp.status, "建 space_admin 角色应 201，实际=${roleResp.status}, body=${roleResp.body}")
        val assignResp = http.postJson(
            "/admv1/roles/${roleResp.json(json).text("id")}/users",
            mapOf("user_ids" to listOf(memberUuid)),
            bearer = adminToken,
            headers = spaceHeaders,
        )
        assertTrue(assignResp.status in 200..299, "给成员分配 space_admin 角色应 2xx，实际=${assignResp.status}, body=${assignResp.body}")

        // 分配后重新登录：角色写在签发的 JWT 里
        val spaceAdminToken = loginSpaceAdmin()
        val listPath = "/admv1/users?page=1&size=5"

        // 对照：同一接口对租户管理员可用
        val adminList = http.get(listPath, bearer = adminToken, headers = spaceHeaders)
        assertEquals(200, adminList.status, "租户管理员列出租户用户应 200，实际=${adminList.status}, body=${adminList.body}")

        http.get(listPath, bearer = spaceAdminToken, headers = spaceHeaders)
            .assertProblem(json, 403, "forbidden", "space_admin 列出全租户用户")
    }

    private fun requireDataArray(body: JsonNode, context: String): JsonNode {
        val data = body.get("data")
        assertTrue(
            data != null && data.isArray,
            "$context 响应应包含数组字段 data，实际 body=$body",
        )
        return data
    }

    private fun containsUsername(dataArray: JsonNode, username: String): Boolean {
        for (item in dataArray) {
            val node = item.get("username")
            if (node != null && node.isString && node.stringValue() == username) {
                return true
            }
        }
        return false
    }

    /**
     * 只读统计 `/admv1/users` 上的租户不匹配审计行数——`UiamProblemBridgeAdvice` 落库时的
     * `action` / `module` / `request_url` 三元组；`SELECT COUNT(*)` 在 MySQL 与 PG 上语法一致。
     */
    private fun countTenantMismatchAudits(): Int =
        DriverManager.getConnection(E2eEnv.jdbcUrl, E2eEnv.dbUser, E2eEnv.dbPassword).use { conn ->
            conn.prepareStatement(
                "SELECT COUNT(*) FROM sys_logs WHERE action = ? AND module = ? AND request_url = ?",
            ).use { stmt ->
                stmt.setString(1, "TENANT_MISMATCH")
                stmt.setString(2, "tenant-isolation")
                stmt.setString(3, "/admv1/users")
                stmt.executeQuery().use { rs ->
                    assertTrue(rs.next(), "SELECT COUNT(*) 应返回一行")
                    return rs.getInt(1)
                }
            }
        }
}
