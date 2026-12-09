package net.uiam.server.e2e.scenarios

import net.uiam.server.e2e.bootstrap.E2eBootstrap
import net.uiam.server.e2e.support.E2eHttpClient
import net.uiam.server.e2e.support.E2eJson
import net.uiam.server.e2e.support.assertProblem
import net.uiam.server.e2e.support.assertProblemEnvelope
import net.uiam.server.e2e.support.json
import net.uiam.server.e2e.support.text
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * S7 错误契约场景：过滤器层与安全链的拒绝、服务层与管理端边界的业务失败
 * 全部走统一错误出口。
 *
 * 此前这些位置各自手写旧格式响应体：安全链未登录 / 无权限只写状态码、JWT 无效是
 * RFC 6750 的 `{error, error_description}`、API Key 无效是已退役的 `{code:401, msg}`、
 * 租户识别不到是 `{error: missing_tenant}`、会话桥验签失败落容器错误页。
 * 现在一律 problem+json（API 契约约定 §十六）。
 *
 * 限流 429 的出口由 `ConnectorRateLimitFilterTest` 单测钉死（E2E 不做压测）。
 */
class ErrorContractScenario(
    private val http: E2eHttpClient,
    private val json: E2eJson,
    private val boot: E2eBootstrap,
) {
    private val h get() = boot.handles

    /** 受保护路径：/v1/connectors/identities 必须登录（R16） */
    private val protectedPath = "/v1/connectors/identities?user_id=anyone"

    private fun tenantHeaders() = mapOf("X-Tenant-Code" to h.tenantA.code)

    /** 未登录：安全链的 AuthenticationEntryPoint → 401 unauthorized，保留 RFC 6750 质询头 */
    fun anonymousRequestIsUnauthorizedProblem() {
        val resp = http.get(protectedPath)

        resp.assertProblem(json, 401, "unauthorized", "未登录访问受保护端点")
        resp.assertProblemEnvelope(json, "未登录 401")
        assertEquals(
            "Bearer",
            resp.headers.firstValue("WWW-Authenticate").orElse("<absent>"),
            "安全链的 401 必须带 WWW-Authenticate: Bearer",
        )
    }

    /** 验签 / 解码失败的 JWT：JwtAuthenticationFilter → 401 token_invalid，中性文案 */
    fun undecodableTokenIsTokenInvalidProblem() {
        val resp = http.get(protectedPath, bearer = "not-a-jwt", headers = tenantHeaders())

        resp.assertProblem(json, 401, "token_invalid", "无法解码的 JWT")
        assertEquals("令牌无效或已过期", resp.json(json).text("detail"), "解码器细节不得出网")
        assertEquals(
            """Bearer error="invalid_token"""",
            resp.headers.firstValue("WWW-Authenticate").orElse(null),
            "JWT 被拒的 401 质询头应注明 invalid_token",
        )
    }

    /** 未知 API Key：PersonalApiKeyAuthFilter → 401 credential_invalid */
    fun unknownApiKeyIsCredentialInvalidProblem() {
        val resp = http.get(protectedPath, bearer = "sk-no-such-key-in-e2e-db", headers = tenantHeaders())

        resp.assertProblem(json, 401, "credential_invalid", "未知 API Key")
        assertTrue(
            resp.headers.firstValue("WWW-Authenticate").isPresent,
            "API Key 被拒的 401 必须带 WWW-Authenticate 质询头",
        )
    }

    /** 普通成员访问租户管理面：安全链授权规则 → AccessDeniedHandler → 403 forbidden */
    fun memberWithoutAdminRoleIsForbiddenProblem() {
        val memberToken = boot.provisionMember(h.tenantA, "e2e-plain-member", "E2E Plain Member")

        val resp = http.get("/admv1/users", bearer = memberToken, headers = mapOf("X-Space-Id" to h.tenantA.spaceUuid))

        resp.assertProblem(json, 403, "forbidden", "普通成员访问租户管理 API")
    }

    /** 裸 localhost + 无租户头：TenantResolverFilter → 400 invalid_parameter（此前 {error: missing_tenant}） */
    fun unresolvableTenantIsInvalidParameterProblem() {
        val resp = http.get("/v1/no-such-endpoint")

        resp.assertProblem(json, 400, "invalid_parameter", "无法识别租户的请求")
    }

    /** 无状态授权与个人端点拒绝坏 token 与非法 client_id，统一返回 problem+json */
    fun statelessAuthorizeEndpointsRejectBadTokenAndInvalidClientAsProblem() {
        val paramsResp = http.get(
            "/v1/auth/authorize/params?client_id=${h.webApp.clientId}&redirect_uri=${java.net.URLEncoder.encode(h.webApp.redirectUri, java.nio.charset.StandardCharsets.UTF_8)}",
            bearer = "not-a-jwt",
            headers = tenantHeaders(),
        )
        paramsResp.assertProblem(json, 401, "token_invalid", "无状态 authorize/params 的坏 token")

        val authorizeResp = http.get(
            "/oidc/authorize?response_type=code&client_id=no-such-client&redirect_uri=https://e2e.client/callback",
        )
        authorizeResp.assertProblem(json, 400, "invalid_parameter", "OIDC authorize 未知 client_id")

        val meResp = http.get("/v1/auth/me", bearer = "not-a-jwt", headers = tenantHeaders())
        meResp.assertProblem(json, 401, "authentication_failed", "/v1/auth/me 的坏 token")
    }

    // —— 服务层与管理端边界（R18 第二波）：用户可触发的业务失败不再落 500 / 容器错误页 ——

    private fun tenantAdmin() = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)

    private fun tenantAdminHeaders() = mapOf("X-Space-Id" to h.tenantA.spaceUuid)

    /** 路径变量直达仓储分支：非法空间状态此前落兜底 500 internal */
    fun unknownSpaceStatusIsInvalidParameterProblem() {
        val resp = http.get("/admv1/spaces/status/not-a-status", bearer = tenantAdmin(), headers = tenantAdminHeaders())

        resp.assertProblem(json, 400, "invalid_parameter", "非法的空间状态筛选")
        resp.assertProblemEnvelope(json, "非法的空间状态筛选")
    }

    /**
     * 删除已挂在角色上的权限：挂链随之清掉，角色的权限列表不残留死链。
     * 此前 `authz_role_permissions` 里的挂链不动，该角色的权限列表整单 500。
     */
    fun deletingPermissionAttachedToRoleKeepsRolePermissionListing() {
        val token = tenantAdmin()
        val headers = tenantAdminHeaders()

        fun createPermission(code: String, name: String): String {
            val resp = http.postJson("/admv1/spaces/permissions", mapOf("code" to code, "name" to name), bearer = token, headers = headers)
            assertEquals(201, resp.status, "创建权限 $code 应 201，实际=${resp.status} body=${resp.body}")
            return resp.json(json).text("id")
        }

        val doomedUuid = createPermission("e2e:perm:doomed", "E2E Doomed Permission")
        val keptUuid = createPermission("e2e:perm:kept", "E2E Kept Permission")
        val roleResp = http.postJson(
            "/admv1/roles",
            mapOf("code" to "e2e-dangling-link-role", "name" to "E2E Dangling Link Role"),
            bearer = token,
            headers = headers,
        )
        assertEquals(201, roleResp.status, "创建角色应 201，实际=${roleResp.status} body=${roleResp.body}")
        val roleUuid = roleResp.json(json).text("id")
        val attachResp = http.postJson(
            "/admv1/roles/$roleUuid/permissions",
            mapOf("permission_ids" to listOf(doomedUuid, keptUuid)),
            bearer = token,
            headers = headers,
        )
        assertTrue(attachResp.status in 200..299, "给角色挂权限应 2xx，实际=${attachResp.status} body=${attachResp.body}")

        val deleteResp = http.delete("/admv1/spaces/permissions/$doomedUuid", bearer = token, headers = headers)
        assertTrue(deleteResp.status in 200..299, "删除已挂在角色上的权限应 2xx，实际=${deleteResp.status} body=${deleteResp.body}")

        val listResp = http.get("/admv1/roles/$roleUuid/permissions", bearer = token, headers = headers)
        assertEquals(
            200,
            listResp.status,
            "删掉一个已挂权限后，角色权限列表仍应 200，实际=${listResp.status} body=${listResp.body}",
        )
        // Jackson 3 的 JsonNode 自带 map（对自身应用函数），须用 values() 取数组元素
        val listed = listResp.json(json).get("data")?.values()?.map { it.asText() }.orEmpty()
        assertTrue(keptUuid in listed, "仍在的权限应保留在列表里，实际 body=${listResp.body}")
        assertTrue(doomedUuid !in listed, "已删权限不得残留在列表里，实际 body=${listResp.body}")
    }

    /**
     * 未实现的能力：501 not_implemented problem+json。
     * 此前抛的是 `NotImplementedError`（kotlin.Error，不是 Exception），统一出口的兜底接不到，
     * 落成 Servlet 容器错误页。
     */
    fun unimplementedOrganizationMoveIsNotImplementedProblem() {
        val token = tenantAdmin()
        val headers = tenantAdminHeaders()

        fun createOrganization(code: String, name: String): String {
            val resp = http.postJson(
                "/admv1/organizations",
                mapOf("tenant_id" to h.tenantA.uuid, "type" to "department", "code" to code, "name" to name),
                bearer = token,
                headers = headers,
            )
            assertEquals(201, resp.status, "创建组织 $code 应 201，实际=${resp.status} body=${resp.body}")
            return resp.json(json).text("id")
        }

        val sourceUuid = createOrganization("e2e-move-source", "E2E Move Source")
        val targetUuid = createOrganization("e2e-move-target", "E2E Move Target")

        val resp = http.postJson(
            "/admv1/organizations/$sourceUuid/move-before?targetId=$targetUuid",
            emptyMap<String, Any>(),
            bearer = token,
            headers = headers,
        )

        resp.assertProblem(json, 501, "not_implemented", "未实现的移动能力")
        resp.assertProblemEnvelope(json, "未实现的移动能力")
    }

    /**
     * 管理端的手写错误体：网关配置生成此前就地回 `{"error": "resource_not_found"}`，
     * 适配器失败被 catch-all 吞成 500 并把内部异常文案回显给调用方。
     */
    fun gatewayConfigGenerationErrorsAreProblemJson() {
        val token = tenantAdmin()
        val headers = tenantAdminHeaders()
        val validRoutes = listOf(
            // wire 名为 snake_case（REST 标准 §五.2）
            mapOf(
                "name" to "mcp-demo", "path_prefix" to "/mcp-demo",
                "upstream_service" to "mcp-demo-backend", "upstream_port" to 80,
                "resource_indicator" to "orders-mcp", "tool_level_decision" to true,
            ),
        )
        fun generate(adapterId: String, routes: List<Map<String, Any>>) = http.postJson(
            "/admv1/gateway-adapters/$adapterId/generate-config",
            mapOf(
                "decision_endpoint_url" to "http://uiam:8081/v1/decisions",
                "issuer_url" to "http://localhost:8081",
                "jwks_uri" to "http://localhost:8081/oidc/jwks",
                "routes" to routes,
            ),
            bearer = token,
            headers = headers,
        )

        val unknown = generate("no-such-adapter", validRoutes)
        unknown.assertProblem(json, 404, "resource_not_found", "未知网关适配器")

        val duplicate = generate("higress", validRoutes + validRoutes)
        duplicate.assertProblem(json, 400, "validation_error", "路由名重复")
        assertTrue(duplicate.json(json).text("detail").contains("路由名重复"), "detail 应说明原因，实际=${duplicate.body}")

        val ok = generate("higress", validRoutes)
        assertEquals(200, ok.status, "合法输入应 200，实际=${ok.status} body=${ok.body}")
    }
}
