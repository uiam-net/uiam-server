package net.uiam.server.e2e.scenarios

import net.uiam.server.e2e.bootstrap.E2eBootstrap
import net.uiam.server.e2e.support.E2eHttpClient
import net.uiam.server.e2e.support.E2eJson
import net.uiam.server.e2e.support.E2eJwt
import net.uiam.server.e2e.support.assertProblem
import net.uiam.server.e2e.support.assertProblemEnvelope
import net.uiam.server.e2e.support.json
import net.uiam.server.e2e.support.text
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * S6 社交登录场景（stub IdP：JIT 与预绑定、bridge 票据一次性）。
 *
 * 范围声明（spec S6-6）：社交链路验证到 connector 协议编排 + 身份落库 + token 签发为止，不含与 Google 真实网络的互通。
 */
class SocialLoginScenario(
    private val http: E2eHttpClient,
    private val json: E2eJson,
    private val jwt: E2eJwt,
    private val boot: E2eBootstrap,
) {
    private val h get() = boot.handles

    private val connectorReady: Unit by lazy {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val saveResp = http.putJson(
            path = "/admv1/connectors/${h.tenantA.spaceUuid}/google",
            body = mapOf(
                "name" to "Google E2E",
                "enabled" to true,
                "config" to """{"clientId":"e2e-client","clientSecret":"e2e-secret"}""",
            ),
            bearer = aliceToken,
            headers = mapOf("X-Space-Id" to h.tenantA.spaceUuid),
        )
        assertEquals(200, saveResp.status, "保存 google connector 配置应成功，实际: ${saveResp.body}")
        assertEquals("true", saveResp.json(json).text("saved"), "saved 应为 true，实际: ${saveResp.body}")
    }

    private fun ensureConnector() {
        connectorReady
    }

    private fun authUrl(): String {
        val encodedRedirect = URLEncoder.encode(REDIRECT_URI, StandardCharsets.UTF_8)
        val resp = http.get("/v1/connectors/google/auth-url?space_id=${h.tenantA.spaceUuid}&redirect_uri=$encodedRedirect")
        assertEquals(200, resp.status, "获取 auth-url 应成功，实际: ${resp.body}")
        val body = resp.json(json)
        val url = body.text("authUrl")
        assertTrue(url.startsWith("https://stub.idp.e2e/"), "authUrl 应由 StubGoogleProvider 生成，实际: $url")
        return body.text("state")
    }

    fun jitProvisioningCreatesMembershipAndIssuesTokenViaBridge() {
        ensureConnector()
        val state = authUrl()
        val encodedRedirect = URLEncoder.encode(REDIRECT_URI, StandardCharsets.UTF_8)

        val redirectResp = http.get(
            "/v1/connectors/google/redirect-callback?space_id=${h.tenantA.spaceUuid}&code=jit-1&state=$state&redirect_uri=$encodedRedirect"
        )
        assertEquals(302, redirectResp.status, "redirect-callback 应返回 302，实际: ${redirectResp.status} ${redirectResp.body}")
        val location = assertNotNull(redirectResp.location, "302 应携带 Location 头")
        assertTrue(
            location.startsWith("http://localhost:3003/login?bridge="),
            "Location 应以 http://localhost:3003/login?bridge= 开头，实际: $location",
        )

        val bridgeToken = location.substringAfter("/login?bridge=").substringBefore("&")
        assertTrue(bridgeToken.isNotBlank(), "bridge token 不应为空，Location: $location")

        val consumeResp = http.postJson(
            path = "/v1/authn/bridge/consume",
            body = mapOf("bridge_token" to bridgeToken),
        )
        assertEquals(200, consumeResp.status, "首次消费 bridge 票据应成功，实际: ${consumeResp.body}")
        val consumed = consumeResp.json(json)
        val accessToken = consumed.text("access_token")
        assertTrue(accessToken.isNotBlank(), "access_token 不应为空")
        assertEquals("Bearer", consumed.text("token_type"))
        val claims = jwt.decode(accessToken)
        assertEquals("tenant-a", claims.text("tenant_code"))

        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val usersResp = http.get(
            path = "/admv1/users?q=google-jit-1",
            bearer = aliceToken,
            headers = mapOf("X-Space-Id" to h.tenantA.spaceUuid),
        )
        assertEquals(200, usersResp.status, "查询 JIT 用户应成功，实际: ${usersResp.body}")
        val users = usersResp.json(json)
        assertEquals("google-jit-1", users.text("data.0.username"), "JIT 用户名应为 google-jit-1，实际: ${usersResp.body}")
        assertEquals("jit-1", users.text("data.0.external_id"), "JIT external_id 应为 jit-1，实际: ${usersResp.body}")

        val replayResp = http.postJson(
            path = "/v1/authn/bridge/consume",
            body = mapOf("bridge_token" to bridgeToken),
        )
        assertEquals(401, replayResp.status, "同一 bridge 票据二次消费应返回 401，实际: ${replayResp.status} ${replayResp.body}")
    }

    /**
     * 管理面批量预绑定后，社交回调应签发 token 并落回同一账号。
     *
     * 回归保护（R9）：批量通道曾把 membership id 写进 `connector_social_bindings.user_id`，
     * 而登录按 identity id 解析，预绑定后的回调落不回原账号（403 `feature_disabled`）。
     */
    fun preBoundExternalIdLogsIntoSameAccount() {
        ensureConnector()
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)

        val bindResp = http.postJson(
            path = "/admv1/connectors/google/bindings/batch",
            body = mapOf(
                "items" to listOf(
                    mapOf(
                        "external_id" to "bound-alice",
                        "membership_uuid" to h.tenantA.adminMembershipUuid,
                    ),
                ),
            ),
            bearer = aliceToken,
            headers = mapOf("X-Space-Id" to h.tenantA.spaceUuid),
        )
        assertEquals(200, bindResp.status, "批量预绑定应返回 200，实际: ${bindResp.body}")
        val bindBody = bindResp.json(json)
        val failedNode = bindBody.get("failed")
        assertTrue(failedNode != null && failedNode.isArray && failedNode.isEmpty, "failed 应为空数组，实际: ${bindResp.body}")
        assertEquals("BOUND", bindBody.text("succeeded.0.status"), "预绑定状态应为 BOUND，实际: ${bindResp.body}")

        val state = authUrl()
        val cbResp = http.postJson(
            path = "/v1/connectors/google/callback?space_id=${h.tenantA.spaceUuid}",
            body = mapOf(
                "code" to "bound-alice",
                "redirect_uri" to REDIRECT_URI,
                "state" to state,
            ),
        )
        assertEquals(200, cbResp.status, "预绑定社交回调应返回 200，实际: ${cbResp.body}")
        val cbBody = cbResp.json(json)
        val tokenNode = cbBody.get("token")
        assertTrue(tokenNode != null && !tokenNode.isNull, "预绑定社交回调 token 不应为 null，实际: ${cbResp.body}")
        val accessToken = cbBody.text("token.access_token")
        assertTrue(accessToken.isNotBlank(), "access_token 不应为空，实际: ${cbResp.body}")

        val meResp = http.get("/v1/auth/me", bearer = accessToken)
        assertEquals(200, meResp.status, "/v1/auth/me 应返回 200，实际: ${meResp.body}")
        val meBody = meResp.json(json)
        assertEquals(
            "alice",
            meBody.text("username"),
            "预绑定社交登录应落回 alice，实际 /v1/auth/me: ${meResp.body}，callback: ${cbResp.body}",
        )
    }

    fun mismatchedStateIsRejected() {
        ensureConnector()
        val resp = http.postJson(
            path = "/v1/connectors/google/callback?space_id=${h.tenantA.spaceUuid}",
            body = mapOf(
                "code" to "any-code",
                "redirect_uri" to REDIRECT_URI,
                "state" to "bogus-state",
            ),
        )
        assertTrue(resp.status in 400..499, "不匹配的 state 应返回 4xx，实际: ${resp.status} ${resp.body}")
        val body = resp.json(json)
        val tokenNode = body.get("token")
        assertTrue(tokenNode == null || tokenNode.isNull, "拒绝时不应签发 token，实际: ${resp.body}")
    }

    /**
     * 用户侧社交绑定端点必须登录，且只能操作本人的身份（R16 回归保护）。
     *
     * 此前 `/v1/connectors` 前缀下全部路径整段 permitAll、`JwtAuthenticationFilter` 也跳过这些路径，而绑定目标
     * 取自请求参数 `user_id`：知道某身份 uuid 的任何人都能把自己的社交账号绑到该身份上，再经社交登录冒充对方。
     *
     * 断言分三层，各对应一道独立的防线：
     * 1. 未登录 → 401（SecurityConfig：三个端点移出 `/v1/connectors` 通配放行）；
     * 2. 跨租户：tenant-b 的 bob 在 tenant-a 的空间里绑定 → 403 `tenant_mismatch`（SpaceContextFilter 的租户边界，R15）；
     * 3. 同租户的其他人（最危险的场景）→ 403 `access_denied`（控制器比对 JWT 的 identity_uuid）。
     * 最后确认绑定确实没有发生。
     */
    fun socialBindEndpointsRejectAnonymousAndForeignIdentity() {
        ensureConnector()
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val bobToken = boot.login(h.tenantB.adminUsername, h.tenantB.adminPassword)
        val rivalToken = provisionTenantAUser(RIVAL_USERNAME)
        val aliceIdentityUuid = identityUuidOf(aliceToken)
        val bindPath = "/v1/connectors/google/bind?space_id=${h.tenantA.spaceUuid}&user_id=$aliceIdentityUuid"
        val unbindPath = "/v1/connectors/google/bind?user_id=$aliceIdentityUuid"
        val listPath = "/v1/connectors/identities?user_id=$aliceIdentityUuid"
        fun hijackAttempt() = mapOf("code" to "hijack-alice", "redirect_uri" to REDIRECT_URI, "state" to authUrl())

        // 1. 未登录：安全链拒绝同样走统一错误出口（401 problem+json，码 unauthorized）
        val anonymous = http.postJson(bindPath, hijackAttempt())
        anonymous.assertProblem(json, 401, "unauthorized", "未登录不得绑定社交账号")
        anonymous.assertProblemEnvelope(json, "未登录绑定")
        assertEquals(
            "Bearer",
            anonymous.headers.firstValue("WWW-Authenticate").orElse("<absent>"),
            "安全链的 401 必须带 RFC 6750 质询头",
        )

        // 2. 跨租户
        http.postJson(bindPath, hijackAttempt(), bearer = bobToken).assertProblem(json, 403, "tenant_mismatch", "跨租户绑定")

        // 3. 同租户的其他人：绑定 / 解绑 / 列举一律拒绝
        http.postJson(bindPath, hijackAttempt(), bearer = rivalToken).assertProblem(json, 403, "access_denied", "同租户他人绑定")
        http.delete(unbindPath, bearer = rivalToken).assertProblem(json, 403, "access_denied", "同租户他人解绑")
        http.get(listPath, bearer = rivalToken).assertProblem(json, 403, "access_denied", "同租户他人列举")
        // 解绑 / 列举不带 space_id，跨租户请求也会走到归属校验
        http.delete(unbindPath, bearer = bobToken).assertProblem(json, 403, "access_denied", "跨租户解绑")
        http.get(listPath, bearer = bobToken).assertProblem(json, 403, "access_denied", "跨租户列举")

        // 绑定确实没有发生：本人的绑定列表里不存在被拒的第三方账号
        val ownList = http.get(listPath, bearer = aliceToken)
        assertEquals(200, ownList.status, "本人查询社交绑定应成功，实际=${ownList.status} body=${ownList.body}")
        assertTrue(!ownList.body.orEmpty().contains("hijack-alice"), "被拒的第三方账号不得出现在 alice 的绑定里，实际: ${ownList.body}")
    }

    /**
     * R17：批量预绑定逐条独立事务。含一条 FAILED（成员不存在）的批次里，其余条目的写入必须真实提交；
     * 此前整批共享一个事务，只要有一条在事务内抛异常，整批就被回滚并以 500 结束。
     * 抛异常的条目只回滚自己、不牵连其余，由 SocialBindingAdminServiceTest 用事务管理器桩钉死；
     * 这里验证真实事务管理器下的批次级结果与落库。
     */
    fun batchBindKeepsSuccessfulItemsWhenOneFails() {
        ensureConnector()
        val adminToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val memberOne = boot.provisionMember(h.tenantA, "e2e-batch-one", "E2E Batch One")
        val memberTwo = boot.provisionMember(h.tenantA, "e2e-batch-two", "E2E Batch Two")
        fun membershipUuidOf(token: String): String = http.get("/v1/auth/me", bearer = token).json(json).text("id")

        val resp = http.postJson(
            "/admv1/connectors/google/bindings/batch",
            mapOf(
                "items" to listOf(
                    mapOf("external_id" to "batch-ext-1", "membership_uuid" to membershipUuidOf(memberOne)),
                    mapOf("external_id" to "batch-ext-unknown", "membership_uuid" to "00000000-0000-0000-0000-000000000000"),
                    mapOf("external_id" to "batch-ext-2", "membership_uuid" to membershipUuidOf(memberTwo)),
                ),
            ),
            bearer = adminToken,
            headers = mapOf("X-Space-Id" to h.tenantA.spaceUuid),
        )

        assertEquals(200, resp.status, "批量绑定应 200，实际=${resp.status} body=${resp.body}")
        val body = resp.json(json)
        assertEquals(2, body.get("succeeded").size(), "成功条目数应为 2，实际 body=${resp.body}")
        assertEquals(1, body.get("failed").size(), "失败条目数应为 1，实际 body=${resp.body}")
        assertEquals(1, body.text("failed.0.index").toInt(), "失败的应是第 2 条（下标 1），实际 body=${resp.body}")

        // 成功条目确实已提交：成员本人能看到刚绑定的第三方账号
        val listOne = http.get("/v1/connectors/identities?user_id=${identityUuidOf(memberOne)}", bearer = memberOne)
        assertEquals(200, listOne.status, "成员一列举社交绑定应 200，实际=${listOne.status} body=${listOne.body}")
        assertTrue(listOne.body.orEmpty().contains("batch-ext-1"), "成员一的绑定应已落库，实际: ${listOne.body}")
        val listTwo = http.get("/v1/connectors/identities?user_id=${identityUuidOf(memberTwo)}", bearer = memberTwo)
        assertTrue(listTwo.body.orEmpty().contains("batch-ext-2"), "成员二的绑定应已落库，实际: ${listTwo.body}")
    }

    /** 在 tenant-a 现建一个普通用户并登录——模拟"同租户的同事拿到他人身份 uuid" */
    private fun provisionTenantAUser(username: String): String =
        boot.provisionMember(h.tenantA, username, displayName = "E2E Bind Rival")

    /**
     * 本人管理本人的社交绑定：绑定 → 列举 → 解绑全程放行（R16 修复不得误伤自助流程）。
     * 用例不依赖执行顺序：进入时先解掉 alice 可能已有的 google 绑定，结束时清理自己的绑定。
     */
    fun userManagesOwnSocialBindings() {
        ensureConnector()
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val aliceIdentityUuid = identityUuidOf(aliceToken)
        val unbindPath = "/v1/connectors/google/bind?user_id=$aliceIdentityUuid"
        val listPath = "/v1/connectors/identities?user_id=$aliceIdentityUuid"
        http.delete(unbindPath, bearer = aliceToken)

        val bindResp = http.postJson(
            path = "/v1/connectors/google/bind?space_id=${h.tenantA.spaceUuid}&user_id=$aliceIdentityUuid",
            body = mapOf("code" to "own-social-alice", "redirect_uri" to REDIRECT_URI, "state" to authUrl()),
            bearer = aliceToken,
        )
        assertEquals(200, bindResp.status, "本人绑定社交账号应成功，实际=${bindResp.status} body=${bindResp.body}")
        assertEquals("true", bindResp.json(json).text("bound"), "bound 应为 true，实际: ${bindResp.body}")

        val listResp = http.get(listPath, bearer = aliceToken)
        assertEquals(200, listResp.status, "本人列举社交绑定应成功，实际=${listResp.status} body=${listResp.body}")
        assertTrue(listResp.body.orEmpty().contains("own-social-alice"), "刚绑定的社交账号应出现在列表里，实际: ${listResp.body}")

        val unbindResp = http.delete(unbindPath, bearer = aliceToken)
        assertEquals(200, unbindResp.status, "本人解绑应成功，实际=${unbindResp.status} body=${unbindResp.body}")
        assertEquals("true", unbindResp.json(json).text("unbound"), "unbound 应为 true，实际: ${unbindResp.body}")

        val afterResp = http.get(listPath, bearer = aliceToken)
        assertTrue(!afterResp.body.orEmpty().contains("own-social-alice"), "解绑后不应再出现在列表里，实际: ${afterResp.body}")
    }

    /** 登录 JWT 的 `identity_uuid` claim——uuid-only 契约的身份锚点，即自助绑定端点的 `user_id` 取值 */
    private fun identityUuidOf(token: String): String =
        jwt.decode(token).text("identity_uuid").also {
            assertTrue(it.isNotBlank(), "登录 JWT 应携带 identity_uuid claim")
        }

    companion object {
        private const val REDIRECT_URI = "https://e2e.client/social"
        private const val RIVAL_USERNAME = "e2e-bind-rival"
    }
}
