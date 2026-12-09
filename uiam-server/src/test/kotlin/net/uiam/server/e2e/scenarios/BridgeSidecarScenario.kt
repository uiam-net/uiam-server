package net.uiam.server.e2e.scenarios

import org.springframework.web.socket.CloseStatus
import org.springframework.web.socket.TextMessage
import org.springframework.web.socket.WebSocketHttpHeaders
import org.springframework.web.socket.WebSocketSession
import org.springframework.web.socket.client.standard.StandardWebSocketClient
import org.springframework.web.socket.handler.TextWebSocketHandler
import net.uiam.server.e2e.E2eSuite
import net.uiam.server.e2e.bootstrap.E2eBootstrap
import net.uiam.server.e2e.bootstrap.E2eHandles
import net.uiam.server.e2e.support.E2eHttpClient
import net.uiam.server.e2e.support.E2eJson
import net.uiam.server.e2e.support.E2eSecretMasker
import net.uiam.server.e2e.support.assertProblem
import net.uiam.server.e2e.support.assertProblemEnvelope
import net.uiam.server.e2e.support.json
import net.uiam.server.e2e.support.problemCode
import net.uiam.server.e2e.support.text
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * S12 legacy ERP sidecar bridge 端到端场景（Task 12）。
 *
 * 全链路走真实 HTTP + 真实 WebSocket 容器 + 真实数据库（双方言）：
 * 管理面（创建/轮换/主权/接管）→ 运行面（manifest/sync-tasks/sync-batches/ack/proxy-invoke）
 * → 反向隧道（握手强绑定 + ping/pong + rpc 中继）→ 透传认证 → 回写发件箱。
 *
 * 断言只走 HTTP / WS 线上契约（无 JDBC）：落库 BCrypt 用「隧道关闭后再登录」证明，
 * 组织树唯一性用 tree 端点证明，回写列存储（JSON/JSONB 密文文档）用「中继能解密投递 +
 * ack 幂等」间接证明。
 *
 * 十四个用例有强状态依赖（源凭据 → 轮换 → 隧道 → 同步 → 透传正向见证 → 主权迁移 →
 * 回写 → uiam_master 停回源验密 → HR 一次性密码流 → 代理调用 → REQUIRE_APPROVAL
 * 效果落库），由外层 `E2eSuite.bridgeScenario` 惰性单例持有（@Nested inner class 默认
 * per-method 生命周期会重置组内 lazy 属性，同 S5 裁决），JUnit 按 `@Order(1..14)` 串行执行。
 * 隧道会话在 Order(4) 建立、Order(8) 正向见证中主动关闭（离线窗口）后同用例内重连、
 * Order(11) 再次主动关闭、Order(13) 重连——其余用例全程保活
 * （adapter 对服务端 ping 自动回 pong，75 秒 idle 关闭永不触发）。
 *
 * 异步效果（回写中继 5 秒轮询、审计异步落库、跨用例状态收敛）一律有界轮询等待（≤ 30 秒），
 * 唯一性负断言（回写恰好一次）用「先等到首帧 → ack → 再等一个轮询周期」的两段式观察。
 *
 * 秘密卫生：client_secret / access_token / ERP 口令绝不进断言消息与输出——
 * 含密响应体一律经 [masked] 脱敏后再进失败消息。
 */
class BridgeSidecarScenario(
    private val http: E2eHttpClient,
    private val json: E2eJson,
    private val mapper: ObjectMapper,
    private val boot: E2eBootstrap,
) {
    private val h: E2eHandles get() = boot.handles

    // ================================ 跨用例场景状态 ================================

    /** tenant A 主角身份源（uuid + sidecar client_id + 当前有效明文 secret） */
    private var sourceUuid: String? = null
    private var clientId: String? = null
    private var currentSecret: String? = null

    /** Order(2) 轮换前用旧密钥铸造、轮换后仍在宽限期内有效的 token（AC-01） */
    private var tokenMintedWithOldSecret: String? = null

    /** tenant B 对照源（跨租户负例用） */
    private var sourceBUuid: String? = null
    private var clientBId: String? = null
    private var currentSecretB: String? = null

    /** Order(4) 建立的长连接隧道（adapter 侧扮演 ERP Sidecar）；Order(8) 关闭再重连、Order(11) 关闭、Order(13) 重连 */
    private var tunnel: TunnelHandle? = null

    private fun requireSourceUuid(): String = sourceUuid ?: error("sourceUuid 尚未由 Order(1) 建立")
    private fun requireClientId(): String = clientId ?: error("clientId 尚未建立")
    private fun requireSecret(): String = currentSecret ?: error("currentSecret 尚未建立")
    private fun requireTunnel(): TunnelHandle = tunnel ?: error("tunnel 尚未由 Order(4) 建立")

    // ================================ Order(1) ================================

    /**
     * 管理面创建 erp_sidecar 身份源：201 + 一次性 `sidecar_credentials`；
     * 后续 GET 只见 `client_secret_masked`（脱敏尾巴），全响应无明文 secret。
     */
    fun adminCreatesSidecarSourceAndReceivesOneTimeCredentials() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to h.tenantA.spaceUuid)

        val createResp = http.postJson(
            "/admv1/identity-sources",
            mapOf(
                "name" to "E2E Legacy ERP Sidecar",
                "type" to SOURCE_TYPE_SIDECAR,
                "code" to SOURCE_CODE_A,
                "space_uuid" to h.tenantA.spaceUuid,
                "pass_through_auth_enabled" to true,
                "writeback_enabled" to false,
            ),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(201, createResp.status, "POST /admv1/identity-sources 应 201，实际=${createResp.status}")
        val created = createResp.json(json)
        val uuid = created.text("id")
        val credentials = created.get("sidecar_credentials")
        // 明文提取先于含响应体的断言：失败消息必须能脱敏本次明文 client_secret
        // （复审 round 1 实证：先断言后提取时 masked() 拿到 null，消息原样带密）。
        // 安全调用而非 credentials!!——凭据缺失时「凭据缺失」断言（而非 NPE）才是正确出口。
        val issuedClientId = credentials?.text("client_id").orEmpty()
        val issuedSecret = credentials?.text("client_secret").orEmpty()
        assertTrue(uuid.isNotBlank(), "创建响应应携带身份源 uuid: ${masked(createResp.body.orEmpty(), issuedSecret)}")
        assertTrue(
            credentials != null && credentials.isObject,
            "创建响应应携带一次性 sidecar_credentials: ${masked(createResp.body.orEmpty(), issuedSecret)}",
        )
        assertTrue(issuedClientId.isNotBlank() && issuedSecret.isNotBlank(), "一次性凭据 client_id/client_secret 不应为空")
        assertEquals(SOURCE_TYPE_SIDECAR, created.text("type"), "type 应为 $SOURCE_TYPE_SIDECAR")
        assertEquals("erp_master", created.text("sovereignty_mode"), "新建源主权应从 erp_master 起步")
        assertEquals("true", created.text("pass_through_auth_enabled"), "透传认证开关应回显 true")

        sourceUuid = uuid
        clientId = issuedClientId
        currentSecret = issuedSecret

        // 后续 GET：只见脱敏尾巴，绝无明文 secret，也无 sidecar_credentials 节点
        val getResp = http.get("/admv1/identity-sources/$uuid", bearer = aliceToken, headers = spaceHeader)
        assertEquals(200, getResp.status, "GET /admv1/identity-sources/{uuid} 应 200，实际=${getResp.status}")
        val detail = getResp.json(json)
        assertEquals(issuedClientId, detail.text("client_id"), "GET 应回显 sidecar client_id")
        assertEquals(
            SECRET_MASK + issuedSecret.takeLast(4),
            detail.text("client_secret_masked"),
            "client_secret_masked 应为固定掩码 + 明文后 4 位尾巴",
        )
        assertTrue(
            detail.get("sidecar_credentials")?.isNull != false,
            "GET 响应不得再出现 sidecar_credentials 明文凭据（null 节点除外）: ${masked(getResp.body.orEmpty(), issuedSecret)}",
        )
        assertFalse(
            getResp.body.orEmpty().contains(issuedSecret),
            "GET 响应体不得包含明文 client_secret",
        )
    }

    // ================================ Order(2) ================================

    /**
     * AC-01 双密钥重叠轮换：轮换前旧密钥铸造的 token 与轮换后新密钥铸造的 token
     * 在宽限期内都能 200 打到运行面 /manifest；此后 GET 只见新尾巴，无明文。
     */
    fun rotatingSidecarSecretKeepsOldSecretValidDuringGraceWindow() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to h.tenantA.spaceUuid)
        val oldSecret = requireSecret()

        // 轮换前：旧密钥铸造 token（留存到轮换后使用）
        val oldToken = mintSidecarToken(requireClientId(), oldSecret)
        tokenMintedWithOldSecret = oldToken

        // 轮换：新明文仅本次返回
        val rotateResp = http.postJson(
            "/admv1/identity-sources/${requireSourceUuid()}/rotate-secret",
            body = null,
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(200, rotateResp.status, "POST rotate-secret 应 200，实际=${rotateResp.status}")
        val rotated = rotateResp.json(json)
        val newSecret = rotated.text("client_secret")
        assertTrue(newSecret.isNotBlank() && newSecret != oldSecret, "rotate-secret 应返回新的明文 secret")
        assertTrue(
            rotated.text("old_secret_expires_at").isNotBlank(),
            // newSecret 显式传入：此刻 currentSecret 仍是旧密钥，依赖字段顺序会漏脱敏
            "轮换响应应携带旧密钥宽限截止时间（双密钥重叠）: ${masked(rotateResp.body.orEmpty(), newSecret)}",
        )
        currentSecret = newSecret

        // 宽限期内：旧 token 与新 token 都能 200 打到 /manifest
        listOf(
            "轮换前铸造的旧密钥 token" to oldToken,
            "轮换后铸造的新密钥 token" to mintSidecarToken(requireClientId(), newSecret),
        ).forEach { (scene, token) ->
            val manifest = http.get(
                "/v1/bridge/sources/${requireSourceUuid()}/manifest",
                bearer = token,
            )
            assertEquals(200, manifest.status, "$scene 访问 /manifest 应 200，实际=${manifest.status}")
            assertEquals(requireSourceUuid(), manifest.json(json).text("source_uuid"), "$scene 的 manifest.source_uuid 不匹配")
            assertEquals("tenant-a", manifest.json(json).text("tenant_code"), "$scene 的 manifest.tenant_code 不匹配")
            assertEquals("erp_master", manifest.json(json).text("sovereignty_mode"), "$scene 的 manifest.sovereignty_mode 不匹配")
            assertEquals("true", manifest.json(json).text("pass_through_auth_enabled"), "manifest 透传开关应为 true")
            assertEquals(h.tenantA.spaceUuid, manifest.json(json).text("space_uuid"), "manifest.space_uuid 应为绑定空间")
        }

        // 轮换后的管理面 GET：只带新尾巴，绝无明文
        val getResp = http.get(
            "/admv1/identity-sources/${requireSourceUuid()}",
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(200, getResp.status, "轮换后 GET 应 200，实际=${getResp.status}")
        val detail = getResp.json(json)
        assertEquals(SECRET_MASK + newSecret.takeLast(4), detail.text("client_secret_masked"), "masked 尾巴应更新为新 secret 后 4 位")
        assertTrue(
            detail.get("sidecar_credentials")?.isNull != false,
            "轮换后的 GET 不得携带 sidecar_credentials 明文凭据（null 节点除外）",
        )
        assertFalse(getResp.body.orEmpty().contains(newSecret), "GET 响应体不得包含明文 client_secret")
        assertFalse(getResp.body.orEmpty().contains(oldSecret), "GET 响应体不得包含旧明文 client_secret")
    }

    // ================================ Order(3) ================================

    /** tenant B 的 sidecar token 打 tenant A 源的运行面：403 bridge_source_forbidden（fail-closed）。 */
    fun sidecarTokenOfAnotherTenantIsRejectedOnRuntimeFace() {
        val bobToken = boot.login(h.tenantB.adminUsername, h.tenantB.adminPassword)
        val spaceHeaderB = mapOf("X-Space-Id" to h.tenantB.spaceUuid)

        val createResp = http.postJson(
            "/admv1/identity-sources",
            mapOf(
                "name" to "E2E Legacy ERP Sidecar B",
                "type" to SOURCE_TYPE_SIDECAR,
                "code" to SOURCE_CODE_B,
                "space_uuid" to h.tenantB.spaceUuid,
                "pass_through_auth_enabled" to false,
            ),
            bearer = bobToken,
            headers = spaceHeaderB,
        )
        assertEquals(201, createResp.status, "tenant B 创建 sidecar 源应 201，实际=${createResp.status}")
        val credentials = createResp.json(json).get("sidecar_credentials")
        assertTrue(credentials != null && credentials.isObject, "tenant B 源创建响应应携带一次性凭据")
        sourceBUuid = createResp.json(json).text("id")
        clientBId = credentials!!.text("client_id")
        currentSecretB = credentials.text("client_secret")

        val tokenB = mintSidecarToken(clientBId!!, currentSecretB!!)
        val crossResp = http.get(
            "/v1/bridge/sources/${requireSourceUuid()}/manifest",
            bearer = tokenB,
        )
        crossResp.assertProblem(json, 403, "bridge_source_forbidden", "他租户 sidecar token 访问 A 源 manifest")
        crossResp.assertProblemEnvelope(json, "跨租户 403")
    }

    // ================================ Order(4) ================================

    /**
     * 隧道握手强绑定：错凭证 → 403 problem+json；匿名 → 401 problem+json；
     * 正确凭证 → 升级成功且 ping/pong 往返。成功会话保活到 Order(8)（正向见证主动关闭）。
     */
    fun tunnelHandshakeIsBoundToSourceCredential() {
        // (a) 有效但绑错应用的 token（bootstrap 共享 M2M 应用）→ 403 problem+json
        val m2mSecret = boot.resetSecret(h.m2mApp)
        val wrongToken = mintMachineToken(h.m2mApp.clientId, m2mSecret)
        val wrongResp = rawTunnelHandshake(requireSourceUuid(), wrongToken)
        wrongResp.assertProblem(json, 403, "bridge_source_forbidden", "错凭证隧道握手")
        wrongResp.assertProblemEnvelope(json, "错凭证握手 403")

        // (b) 匿名（无 Authorization）→ 安全链 401 problem+json
        val anonResp = rawTunnelHandshake(requireSourceUuid(), bearer = null)
        anonResp.assertProblem(json, 401, "unauthorized", "匿名隧道握手")
        anonResp.assertProblemEnvelope(json, "匿名握手 401")

        // (c) 正确凭证 → 升级成功，ping → pong
        val opened = openTunnel(mintSidecarToken(requireClientId(), requireSecret()))
        tunnel = opened
        opened.sendText(mapper.writeValueAsString(mapOf("type" to "ping", "timestamp" to nowIso())))
        val pong = opened.awaitFrame({ it.str("type") == "pong" }, timeoutMs = 10_000, scene = "服务端 pong 应答")
        assertTrue(pong.str("timestamp").isNotBlank(), "pong 帧应携带 timestamp: $pong")
    }

    // ================================ Order(5) ================================

    /**
     * 同步引擎首个真实数据库执行：乱序组织树（子部门先于父部门、leader 引用先于 user）、
     * 用户 / 权限 / 角色 / 角色分配，第二轮全部 unchanged；组织树唯一、leader 回填为
     * leader 的 membership uuid。
     */
    fun outOfOrderOrgTreeLeadersUsersAndRolesSyncIdempotently() {
        val token = mintSidecarToken(requireClientId(), requireSecret())
        val runtimeBase = "/v1/bridge/sources/${requireSourceUuid()}"

        // Sidecar 领取拉取任务（scheduled）→ pending
        val taskResp = http.postJson(
            "$runtimeBase/sync-tasks",
            mapOf("trigger_type" to "scheduled"),
            bearer = token,
        )
        assertEquals(201, taskResp.status, "POST 运行面 sync-tasks 应 201，实际=${taskResp.status}")
        val taskUuid = taskResp.json(json).text("uuid")
        assertEquals("pending", taskResp.json(json).text("status"), "新建拉取任务应为 pending")
        assertTrue(taskUuid.isNotBlank(), "拉取任务 uuid 不应为空: ${taskResp.body}")

        // ---- 第一轮：org（乱序：子先于父，leader 引用尚未同步）----
        assertBatch(
            http.postJson(
                "$runtimeBase/sync-batches",
                orgBatch(taskUuid, ORG_ITEMS_ROUND1, nextCursor = "erp-org-cursor-1"),
                bearer = token,
            ),
            scene = "org 批次第一轮",
            entityType = "org",
            acceptedCursor = "erp-org-cursor-1",
            created = 2,
        )

        // ---- 第一轮：user（leader 与 3 名员工；批次末尾修复阶段回填 rd 的父与 leader）----
        assertBatch(
            http.postJson(
                "$runtimeBase/sync-batches",
                userBatch(taskUuid, USER_ITEMS_ROUND1, nextCursor = "erp-user-cursor-1"),
                bearer = token,
            ),
            scene = "user 批次第一轮",
            entityType = "user",
            acceptedCursor = "erp-user-cursor-1",
            created = 4,
        )

        // ---- 第一轮：permission / role / role_assignment ----
        assertBatch(
            http.postJson(
                "$runtimeBase/sync-batches",
                permissionBatch(taskUuid, PERMISSION_ITEMS, nextCursor = "erp-perm-cursor-1"),
                bearer = token,
            ),
            scene = "permission 批次第一轮",
            entityType = "permission",
            acceptedCursor = "erp-perm-cursor-1",
            created = 1,
        )
        assertBatch(
            http.postJson(
                "$runtimeBase/sync-batches",
                roleBatch(taskUuid, ROLE_ITEMS, nextCursor = "erp-role-cursor-1"),
                bearer = token,
            ),
            scene = "role 批次第一轮",
            entityType = "role",
            acceptedCursor = "erp-role-cursor-1",
            created = 1,
        )
        assertBatch(
            http.postJson(
                "$runtimeBase/sync-batches",
                roleAssignmentBatch(taskUuid, ASSIGNMENT_ITEMS, nextCursor = "erp-asn-cursor-1"),
                bearer = token,
            ),
            scene = "role_assignment 批次第一轮",
            entityType = "role_assignment",
            acceptedCursor = "erp-asn-cursor-1",
            created = 2,
        )

        // Sidecar 完结回执：任务终态 + 分实体族统计（首轮 created 计数合并进 stats）
        val completeResp = http.postJson(
            "$runtimeBase/sync-tasks/$taskUuid/complete",
            mapOf("status" to "succeeded"),
            bearer = token,
        )
        assertEquals(200, completeResp.status, "sync-tasks complete 应 200，实际=${completeResp.status}")
        val completed = completeResp.json(json)
        assertEquals("succeeded", completed.text("status"), "任务终态应为 succeeded")
        assertEquals("2", completed.text("stats.org.created"), "任务 stats.org.created 应合并首轮 org 计数")
        assertEquals("4", completed.text("stats.user.created"), "任务 stats.user.created 应合并首轮 user 计数")

        // ---- 第二轮：同一批负载重放 → 每一族全部 unchanged（幂等）----
        assertBatch(
            http.postJson("$runtimeBase/sync-batches", orgBatch(null, ORG_ITEMS_ROUND1), bearer = token),
            scene = "org 批次第二轮",
            entityType = "org",
            created = 0, updated = 0, unchanged = 2,
        )
        assertBatch(
            http.postJson("$runtimeBase/sync-batches", userBatch(null, USER_ITEMS_ROUND1), bearer = token),
            scene = "user 批次第二轮",
            entityType = "user",
            created = 0, updated = 0, unchanged = 4,
        )
        assertBatch(
            http.postJson("$runtimeBase/sync-batches", permissionBatch(null, PERMISSION_ITEMS), bearer = token),
            scene = "permission 批次第二轮",
            entityType = "permission",
            created = 0, updated = 0, unchanged = 1,
        )
        assertBatch(
            http.postJson("$runtimeBase/sync-batches", roleBatch(null, ROLE_ITEMS), bearer = token),
            scene = "role 批次第二轮",
            entityType = "role",
            created = 0, updated = 0, unchanged = 1,
        )
        assertBatch(
            http.postJson("$runtimeBase/sync-batches", roleAssignmentBatch(null, ASSIGNMENT_ITEMS), bearer = token),
            scene = "role_assignment 批次第二轮",
            entityType = "role_assignment",
            created = 0, updated = 0, unchanged = 2,
        )

        // ---- HTTP 侧核对组织树与回填结果（唯一性 / 父子关系 / leader=membership uuid）----
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to h.tenantA.spaceUuid)

        // 树读取用超管 + 显式 tenantId（A 租户 uuid）：OrganizationController.resolveTenantId
        // 对租户管理员取 RequestContext 内部 id 再走 tenantBaseService.getByUuid(数字串)，
        // uuid 列 vs 数字串在 PG 直接 500（run 5 实证，非 bridge 范围的产品缺陷，报告记录）；
        // 系统管理员路径传 uuid 参数则两种方言都正确绑定。同一份数据，只换合法调用方。
        val treeResp = http.get(
            "/admv1/organizations/tree?tenantId=${h.tenantA.uuid}",
            bearer = h.superAdminToken,
        )
        assertEquals(200, treeResp.status, "GET organizations/tree 应 200: ${treeResp.body}")
        val roots = treeResp.json(json).get("data")
        assertTrue(roots != null && roots.isArray, "组织树 data 应为数组: ${treeResp.body}")
        val hqNode = roots.firstOrNull { it.str("code") == ORG_HQ_CODE }
        assertTrue(hqNode != null, "组织树根应包含 $ORG_HQ_CODE: ${treeResp.body}")
        val rdNode = hqNode!!.get("children")?.firstOrNull { it.str("code") == ORG_RD_CODE }
        assertTrue(rdNode != null, "$ORG_HQ_CODE 下应挂唯一子部门 $ORG_RD_CODE: ${treeResp.body}")
        // ERP fixture 组织唯一性：只取树中 erp-hq / erp-rd 的多重集做精确断言（Task 16 回归根因 2）。
        // 整树绝对计数在整套件下不成立——同一 server 的 S1-S11 会在 A 租户留下额外组织
        // （e2e-move-source 等）；多重集断言仍能抓乱序批次重放产生的重复组织：
        // erp-hq / erp-rd 出现第二次即失败。
        val erpOrgCodes = collectTreeCodes(roots).filter { it == ORG_HQ_CODE || it == ORG_RD_CODE }
        assertEquals(
            listOf(ORG_HQ_CODE, ORG_RD_CODE),
            erpOrgCodes.sorted(),
            "第二轮重放后 ERP 组织应恰好各一份（乱序批次未产生重复组织），实际=$erpOrgCodes: ${treeResp.body}",
        )

        val rdUuid = rdNode!!.str("id")
        val leaderUuid = http.get(
            "/admv1/users/by-external-id?externalId=$EXT_LEADER",
            bearer = aliceToken,
            headers = spaceHeader,
        ).json(json).text("id")

        val rdDetail = http.get("/admv1/organizations/$rdUuid", bearer = aliceToken, headers = spaceHeader)
        assertEquals(200, rdDetail.status, "GET 组织详情应 200: ${rdDetail.body}")
        assertEquals(hqNode.str("id"), rdDetail.json(json).text("parent_id"), "rd 的 parent_id 应已回填为 hq")
        assertEquals(leaderUuid, rdDetail.json(json).text("leader_id"), "rd 的 leader_id 应已回填为 leader 的 membership uuid")

        // leader 由同步创建、未走透传登录：无本地口令凭证
        val leaderDetail = http.get("/admv1/users/$leaderUuid", bearer = aliceToken, headers = spaceHeader)
        assertEquals(200, leaderDetail.status, "GET leader 详情应 200: ${leaderDetail.body}")
        assertEquals(EXT_LEADER, leaderDetail.json(json).text("external_id"), "leader.external_id 应为 ERP 外部 id")
        assertEquals("false", leaderDetail.json(json).text("has_password"), "同步成员未登录前不应有本地口令凭证")

        // emp-a 已挂上 erp-manager 角色（role_assignment 同步生效）
        val empAUuid = userUuidByExternalId(EXT_EMP_A, aliceToken, spaceHeader)
        val empARoleCodes = roleCodesOf(empAUuid, aliceToken, spaceHeader)
        assertTrue(SYNC_ROLE_CODE in empARoleCodes, "emp-a 角色列表应含同步角色 $SYNC_ROLE_CODE: $empARoleCodes")

        // 管理面手动触发：隧道收到 sync.trigger_pull（Task 3 唤醒接线）
        val manualResp = http.postJson(
            "/admv1/identity-sources/${requireSourceUuid()}/sync-tasks",
            body = null,
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(201, manualResp.status, "管理面手动触发同步任务应 201，实际=${manualResp.status}")
        val manualTaskUuid = manualResp.json(json).text("uuid")
        assertEquals("pending", manualResp.json(json).text("status"), "手动任务应落 pending")
        val triggerFrame = requireTunnel().awaitFrame(
            { it.str("type") == "rpc_request" && it.str("method") == METHOD_TRIGGER_PULL && it.path("payload").str("sync_task_uuid") == manualTaskUuid },
            timeoutMs = 10_000,
            scene = "手动任务的 sync.trigger_pull 通知",
        )
        assertEquals("manual", triggerFrame.path("payload").str("trigger"), "trigger_pull.trigger 应为 manual: $triggerFrame")
    }

    // ================================ Order(6) ================================

    /**
     * erp_master 源端托管只读：PUT 托管成员 / DELETE 托管组织 → 409 source_managed_readonly；
     * 本地追加的 native 角色在第三次 role_assignment 重放后原样保留（native overlay）。
     */
    fun erpMasterLocksSyncedEntitiesAndKeepsNativeRoleOverlays() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to h.tenantA.spaceUuid)
        val empAUuid = userUuidByExternalId(EXT_EMP_A, aliceToken, spaceHeader)
        val rdUuid = orgUuidByCode(ORG_RD_CODE, spaceHeader)

        // 源端托管成员只读
        val putUser = http.putJson(
            "/admv1/users/$empAUuid",
            mapOf("display_name" to "UIAM Edited"),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        putUser.assertProblem(json, 409, "source_managed_readonly", "PUT 托管成员")
        putUser.assertProblemEnvelope(json, "托管成员 409")

        // 源端托管组织只读
        val deleteOrg = http.delete("/admv1/organizations/$rdUuid", bearer = aliceToken, headers = spaceHeader)
        deleteOrg.assertProblem(json, 409, "source_managed_readonly", "DELETE 托管组织")
        deleteOrg.assertProblemEnvelope(json, "托管组织 409")

        // native 角色 overlay：本地建角色并分配给 emp-a
        val nativeRoleResp = http.postJson(
            "/admv1/roles",
            mapOf("code" to NATIVE_ROLE_CODE, "name" to "E2E Native Overlay Role"),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(201, nativeRoleResp.status, "创建 native 角色应 201，实际=${nativeRoleResp.status}: ${nativeRoleResp.body}")
        val nativeRoleUuid = nativeRoleResp.json(json).text("id")
        val attachResp = http.postJson(
            "/admv1/roles/$nativeRoleUuid/users",
            mapOf("user_ids" to listOf(empAUuid)),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertTrue(attachResp.status in 200..299, "native 角色分配应 2xx，实际=${attachResp.status}: ${attachResp.body}")

        // 第三次 role_assignment 重放（同一负载）：全 unchanged，native 角色不受影响
        val token = mintSidecarToken(requireClientId(), requireSecret())
        assertBatch(
            http.postJson(
                "/v1/bridge/sources/${requireSourceUuid()}/sync-batches",
                roleAssignmentBatch(null, ASSIGNMENT_ITEMS),
                bearer = token,
            ),
            scene = "role_assignment 第三轮重放",
            entityType = "role_assignment",
            created = 0, updated = 0, unchanged = 2,
        )

        val roleCodes = roleCodesOf(empAUuid, aliceToken, spaceHeader)
        assertTrue(SYNC_ROLE_CODE in roleCodes, "同步角色 erp-manager 应仍在 emp-a 角色列表: $roleCodes")
        assertTrue(NATIVE_ROLE_CODE in roleCodes, "native 角色 $NATIVE_ROLE_CODE 应在重放后保留: $roleCodes")
    }

    // ================================ Order(7) ================================

    /** 员工禁用即时生效：此前签发的 JWT 被拒、登录失败（状态级联吊销）。 */
    fun disabledEmployeeLosesAccessImmediately() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to h.tenantA.spaceUuid)

        // emp-b 经隧道透传登录（adapter 只认 ERP 口令）→ 迁移 BCrypt
        val tokenBefore = boot.login(USERNAME_EMP_B, LEGACY_PASSWORD)
        assertTrue(tokenBefore.isNotBlank(), "emp-b 透传登录应签发 token")
        val empBUuid = userUuidByExternalId(EXT_EMP_B, aliceToken, spaceHeader)
        assertEquals(
            "true",
            http.get("/admv1/users/$empBUuid", bearer = aliceToken, headers = spaceHeader).json(json).text("has_password"),
            "透传 VERIFIED 后 emp-b 应已迁移本地 BCrypt 凭证",
        )

        // 同步禁用：status=disabled 条目 → updated=1
        val disabledItems = userItemsWithEmpBDisabled()
        val token = mintSidecarToken(requireClientId(), requireSecret())
        assertBatch(
            http.postJson(
                "/v1/bridge/sources/${requireSourceUuid()}/sync-batches",
                userBatch(null, disabledItems, nextCursor = "erp-user-cursor-2"),
                bearer = token,
            ),
            scene = "user 禁用批次",
            entityType = "user",
            created = 0, updated = 1, unchanged = 3,
        )
        assertEquals(
            "0",
            http.get("/admv1/users/$empBUuid", bearer = aliceToken, headers = spaceHeader).json(json).text("status"),
            "emp-b 落库状态应为 disabled(0)",
        )

        // 此前签发的 JWT 即时断流：SubjectTokenRevocation 拉黑真实 jti，
        // JwtAuthenticationFilter 在黑名单命中处先行 401 token_revoked（黑名单检查
        // 位于 converter 之前，不受后续 suspended 断流影响）。探测端点必须是
        // JWT 过滤器守卫面——/v1/auth/me 是公开路径（session 放行）不适用。
        val revokedResp = http.get("/admv1/users?page=1&size=1", bearer = tokenBefore)
        revokedResp.assertProblem(json, 401, "token_revoked", "禁用成员存量 JWT 访问管理端")
        revokedResp.assertProblemEnvelope(json, "禁用后存量 JWT 401")

        // 登录被拒（识别不到可用候选 → invalid_credentials，同错密口径）
        val flow = boot.startFlow()
        val loginResp = boot.submitStageRaw(
            flow,
            mapOf("identifier" to USERNAME_EMP_B, "password" to LEGACY_PASSWORD),
        )
        // 登录类失败响应若意外携带 token，消息里也必须脱敏（masked 含 JWT 形态兜底）
        assertEquals(400, loginResp.status, "禁用成员登录应 400，实际=${loginResp.status}: ${masked(loginResp.body.orEmpty())}")
        assertEquals("invalid_credentials", loginResp.problemCode(json), "禁用成员登录错误码应为 invalid_credentials")
        assertFalse(loginResp.body.orEmpty().contains("access_token"), "禁用成员登录不得下发 token")
    }

    // ================================ Order(8) ================================

    /**
     * 透传正向见证（评审恢复）——刻意放在主权迁移之前：这是 D9 生效前唯一能证明
     * 「隧道正向验密路径」的窗口。Order(9) 切 hybrid、Order(10) 切 uiam_master 之后，
     * 源端验密通道即被 D9 关死（Order(11) 的负例），本用例必须在 erp_master 阶段跑完：
     * (a) adapter 拒绝的错口令 → invalid_credentials（REJECTED 线上传播）；
     * (b) 正确 ERP 口令经真实 WS 隧道 VERIFIED → 登录签发 token；
     * (c) has_password 翻转 true——透传 VERIFIED 后 BCrypt 迁移落库；
     * (d) 隧道关闭后，已迁移成员（emp-c）用同一口令本地登录仍成功（BCrypt 直接命中）；
     * (e) 从未迁移的成员（leader）+ 隧道关闭 → 503 identity_source_unreachable（基础设施
     *     失败而非凭据失败；不计入凭据失败锁定，leader 留给 Order(12) 的一次性密码流）。
     * 结束时重连隧道（新会话），Order(10) 的回写帧断言仍需在线隧道。
     */
    fun legacyPasswordVerifiesThroughTunnelAndMigratesToBcrypt() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to h.tenantA.spaceUuid)
        val empCUuid = userUuidByExternalId(EXT_EMP_C, aliceToken, spaceHeader)
        assertEquals(
            "false",
            http.get("/admv1/users/$empCUuid", bearer = aliceToken, headers = spaceHeader).json(json).text("has_password"),
            "emp-c 登录前不应有本地口令凭证",
        )

        // (a) 错口令：adapter verified=false → REJECTED → invalid_credentials
        val wrongFlow = boot.startFlow()
        val wrongResp = boot.submitStageRaw(
            wrongFlow,
            mapOf("identifier" to USERNAME_EMP_C, "password" to "Wrong#Legacy!999"),
        )
        assertEquals(400, wrongResp.status, "透传错口令应 400，实际=${wrongResp.status}: ${masked(wrongResp.body.orEmpty())}")
        assertEquals("invalid_credentials", wrongResp.problemCode(json), "透传错口令错误码应为 invalid_credentials")

        // (b)(c) 正确 ERP 口令：透传 VERIFIED → 登录完成 + 迁移 BCrypt
        val migratedToken = boot.login(USERNAME_EMP_C, LEGACY_PASSWORD)
        assertTrue(migratedToken.isNotBlank(), "透传正确口令登录应签发 token")
        assertEquals(
            "true",
            http.get("/admv1/users/$empCUuid", bearer = aliceToken, headers = spaceHeader).json(json).text("has_password"),
            "透传 VERIFIED 后 emp-c 应已迁移本地 BCrypt 凭证",
        )

        // 离线窗口：关闭隧道（本用例末尾重连）
        requireTunnel().close()
        tunnel = null

        // (d) 隧道关闭：已迁移成员本地登录仍可用（BCrypt 直接命中，无隧道依赖）
        val localToken = boot.login(USERNAME_EMP_C, LEGACY_PASSWORD)
        assertTrue(localToken.isNotBlank(), "隧道关闭后已迁移成员登录应仍成功")

        // (e) 从未迁移的成员（leader）+ 隧道关闭 → 503 identity_source_unreachable（非凭据失败）
        val unreachableFlow = boot.startFlow()
        val unreachableResp = boot.submitStageRaw(
            unreachableFlow,
            mapOf("identifier" to USERNAME_LEADER, "password" to LEGACY_PASSWORD),
        )
        unreachableResp.assertProblem(json, 503, "identity_source_unreachable", "未迁移成员隧道离线登录")
        unreachableResp.assertProblemEnvelope(json, "隧道离线 503")

        // 重连隧道（重开新会话；D9 之前的 erp_master 阶段，Order(10) 回写帧断言仍需在线隧道）
        tunnel = openTunnel(mintSidecarToken(requireClientId(), requireSecret()))
    }

    // ================================ Order(9) ================================

    /** hybrid 接管阻断入站覆盖：claim 后 UIAM 改名放行，源端重推被 skipped_claimed，UIAM 值保留。 */
    fun hybridClaimStopsInboundOverwrite() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to h.tenantA.spaceUuid)
        val empAUuid = userUuidByExternalId(EXT_EMP_A, aliceToken, spaceHeader)

        // erp_master → hybrid（回写开关保持关闭）
        val hybridResp = http.postJson(
            "/admv1/identity-sources/${requireSourceUuid()}/sovereignty-transition",
            mapOf("target_mode" to "hybrid"),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(200, hybridResp.status, "erp_master → hybrid 应 200，实际=${hybridResp.status}: ${masked(hybridResp.body.orEmpty())}")
        assertEquals("hybrid", hybridResp.json(json).text("sovereignty_mode"), "主权应切到 hybrid")

        // claim 前：托管位仍在，PUT 仍 409
        val putBefore = http.putJson(
            "/admv1/users/$empAUuid",
            mapOf("display_name" to "UIAM Edited"),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        putBefore.assertProblem(json, 409, "source_managed_readonly", "hybrid claim 前 PUT 托管成员")

        // 接管 emp-a：managed_by_source → false
        val claimResp = http.postJson(
            "/admv1/identity-sources/${requireSourceUuid()}/claim",
            mapOf("entity_type" to "user", "uuids" to listOf(empAUuid)),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(200, claimResp.status, "claim 应 200，实际=${claimResp.status}: ${claimResp.body}")
        assertEquals("user", claimResp.json(json).text("entity_type"), "claim 回显实体类型应为 user")
        assertEquals("1", claimResp.json(json).text("claimed"), "claim 应接管 1 个绑定")

        // claim 后：UIAM 侧编辑放行
        val putAfter = http.putJson(
            "/admv1/users/$empAUuid",
            mapOf("display_name" to UIAM_EDITED_NAME),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(200, putAfter.status, "claim 后 PUT emp-a 应 200，实际=${putAfter.status}: ${putAfter.body}")

        // 源端重推（emp-a 仍为 ERP 原负载；emp-b 保持禁用态负载）→ skipped_claimed=1，其余 unchanged
        val token = mintSidecarToken(requireClientId(), requireSecret())
        assertBatch(
            http.postJson(
                "/v1/bridge/sources/${requireSourceUuid()}/sync-batches",
                userBatch(null, userItemsWithEmpBDisabled()),
                bearer = token,
            ),
            scene = "hybrid 重推含已接管条目",
            entityType = "user",
            created = 0, updated = 0, unchanged = 3, skippedClaimed = 1,
        )

        // UIAM 值保留（ERP 值没有覆盖回来）
        assertEquals(
            UIAM_EDITED_NAME,
            http.get("/admv1/users/$empAUuid", bearer = aliceToken, headers = spaceHeader).json(json).text("display_name"),
            "hybrid 接管后 display_name 应保持 UIAM 侧编辑值",
        )
    }

    // ================================ Order(10) ================================

    /**
     * uiam_master 关闭入站同步（409 sovereignty_already_uiam_master）并开启回写：
     * 新建成员 → 恰好一条 sync.writeback 帧（密文发件箱解密中继）；HTTP ack 幂等回执。
     */
    fun uiamMasterClosesInboundSyncAndWritesBackExactlyOnce() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to h.tenantA.spaceUuid)
        val token = mintSidecarToken(requireClientId(), requireSecret())

        // 主权迁移前：manifest 已累积各实体族游标（水位线持久化）
        val manifest = http.get("/v1/bridge/sources/${requireSourceUuid()}/manifest", bearer = token).json(json)
        assertEquals("erp-org-cursor-1", manifest.get("sync_cursors").str("org"), "manifest.org 游标应为首轮批次回写的值")
        assertEquals("erp-user-cursor-2", manifest.get("sync_cursors").str("user"), "manifest.user 游标应为禁用批次回写的值")

        // erp_master/hybrid 阶段不应产生任何回写事件（回写开关关闭 + 目标过滤）
        assertEquals(
            0,
            requireTunnel().countFrames { it.str("type") == "rpc_request" && it.str("method") == METHOD_WRITEBACK },
            "uiam_master 之前不应有任何 sync.writeback 帧",
        )

        // hybrid → uiam_master + 打开回写
        val uiamMasterResp = http.postJson(
            "/admv1/identity-sources/${requireSourceUuid()}/sovereignty-transition",
            mapOf("target_mode" to "uiam_master", "writeback_enabled" to true),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(200, uiamMasterResp.status, "hybrid → uiam_master 应 200，实际=${uiamMasterResp.status}: ${masked(uiamMasterResp.body.orEmpty())}")
        assertEquals("uiam_master", uiamMasterResp.json(json).text("sovereignty_mode"), "主权应切到 uiam_master")
        assertEquals("true", uiamMasterResp.json(json).text("writeback_enabled"), "回写开关应打开")

        // 入站同步被关死
        val lateBatch = http.postJson(
            "/v1/bridge/sources/${requireSourceUuid()}/sync-batches",
            orgBatch(null, ORG_ITEMS_ROUND1),
            bearer = token,
        )
        lateBatch.assertProblem(json, 409, "sovereignty_already_uiam_master", "uiam_master 后入站同步批次")
        lateBatch.assertProblemEnvelope(json, "uiam_master 409")

        // UIAM 侧新建成员（非同步管线）→ 回写发件箱入队 → 中继经隧道推送
        val newUsername = USERNAME_WTB
        val importResp = http.postJson(
            "/admv1/users/batch",
            mapOf(
                "users" to listOf(
                    mapOf(
                        "username" to newUsername,
                        "external_id" to EXT_WTB,
                        "password" to E2eBootstrap.USER_PASSWORD,
                        "display_name" to "Writeback One",
                    ),
                ),
            ),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(200, importResp.status, "新建回写成员应 200，实际=${importResp.status}: ${importResp.body}")

        // 有界轮询等第一条 sync.writeback 帧（中继 5 秒轮询）
        val frame = requireTunnel().awaitFrame(
            { it.str("type") == "rpc_request" && it.str("method") == METHOD_WRITEBACK },
            timeoutMs = 30_000,
            scene = "sync.writeback 帧",
        )
        val payload = frame.get("payload")
        assertTrue(payload != null && payload.isObject, "sync.writeback 帧应携带 payload: $frame")
        val eventUuid = payload!!.str("event_uuid")
        assertTrue(eventUuid.isNotBlank(), "sync.writeback 载荷应携带 event_uuid: $frame")
        assertEquals("user", payload.str("entity_type"), "回写实体类型应为 user")
        assertEquals("upsert", payload.str("operation"), "新建成员回写操作应为 upsert")
        assertTrue(payload.str("seq_no").isNotBlank(), "回写载荷应携带 seq_no: $frame")
        assertEquals(newUsername, payload.get("payload").str("username"), "回写载荷应携带新建成员的用户名")
        assertEquals("", payload.str("external_id"), "无绑定新建成员入队时无 external_id，帧载荷不得携带")

        // 恰好一条：ack 后再观察一个中继轮询周期，不得出现重复帧
        val ackFirst = http.postJson(
            "/v1/bridge/sources/${requireSourceUuid()}/writeback-events/$eventUuid/ack",
            mapOf("applied" to true),
            bearer = token,
        )
        assertEquals(200, ackFirst.status, "回执 ack 应 200，实际=${ackFirst.status}: ${ackFirst.body}")
        assertEquals("delivered", ackFirst.json(json).text("status"), "applied=true 后事件状态应为 delivered")

        // 重放 ack：终态幂等 no-op
        val ackReplay = http.postJson(
            "/v1/bridge/sources/${requireSourceUuid()}/writeback-events/$eventUuid/ack",
            mapOf("applied" to true),
            bearer = token,
        )
        assertEquals(200, ackReplay.status, "重放 ack 应 200（幂等回显），实际=${ackReplay.status}")
        assertEquals("delivered", ackReplay.json(json).text("status"), "重放 ack 应幂等回显 delivered")

        // 一个以上轮询周期后仍恰好一条帧（回写恰好一次）
        Thread.sleep(WRITEBACK_POLL_MS + OBSERVE_EXTRA_MS)
        assertEquals(
            1,
            requireTunnel().countFrames { it.str("type") == "rpc_request" && it.str("method") == METHOD_WRITEBACK && it.get("payload").str("event_uuid") == eventUuid },
            "同一回写事件不得被重复投递",
        )
    }

    // ================================ Order(11) ================================

    /**
     * D9 见证（uiam_master 阶段不再回源验密）：隧道在线时 legacy ERP 口令也换不来登录
     * （正确口令 → invalid_credentials，凭证不迁移）；隧道关闭后从未迁移的成员登录
     * 不再 503 identity_source_unreachable，而是普通 invalid_credentials——此类员工
     * 的入口由 Order(12) 的一次性密码流承接。
     *
     * 从未迁移主体取 emp-a（emp-c 已在 Order(8) 的透传正向见证中迁移 BCrypt，
     * 不能再作为「无本地凭证」负例；断言集与迁移前完全一致，仅换主体）。
     */
    fun uiamMasterStopsSourceSideVerificationAndNeverReturns503() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to h.tenantA.spaceUuid)
        val empAUuid = userUuidByExternalId(EXT_EMP_A, aliceToken, spaceHeader)
        assertEquals(
            "false",
            http.get("/admv1/users/$empAUuid", bearer = aliceToken, headers = spaceHeader).json(json).text("has_password"),
            "emp-a 此前不应有本地口令凭证",
        )

        // 错口令（隧道在线）：无本地凭证 → 本地口径 invalid_credentials
        val wrongFlow = boot.startFlow()
        val wrongResp = boot.submitStageRaw(
            wrongFlow,
            mapOf("identifier" to USERNAME_EMP_A, "password" to "Wrong#Legacy!999"),
        )
        assertEquals(400, wrongResp.status, "错口令应 400，实际=${wrongResp.status}: ${masked(wrongResp.body.orEmpty())}")
        assertEquals("invalid_credentials", wrongResp.problemCode(json), "错口令错误码应为 invalid_credentials")

        // 正确 ERP 口令（隧道在线）：uiam_master 不回源验密（D9）→ 同样 invalid_credentials，
        // 且不做 BCrypt 迁移（has_password 仍 false）
        val legacyFlow = boot.startFlow()
        val legacyResp = boot.submitStageRaw(
            legacyFlow,
            mapOf("identifier" to USERNAME_EMP_A, "password" to LEGACY_PASSWORD),
        )
        assertEquals(400, legacyResp.status, "uiam_master 下 legacy 口令应 400，实际=${legacyResp.status}: ${masked(legacyResp.body.orEmpty())}")
        assertEquals("invalid_credentials", legacyResp.problemCode(json), "uiam_master 不回源验密 → invalid_credentials")
        assertEquals(
            "false",
            http.get("/admv1/users/$empAUuid", bearer = aliceToken, headers = spaceHeader).json(json).text("has_password"),
            "D9：uiam_master 阶段不得迁移 legacy 口令",
        )

        // 关闭隧道（Order(13) 重连）
        requireTunnel().close()
        tunnel = null

        // 从未迁移的成员（leader）+ 隧道关闭 → 不再 503（D9），按普通凭据错误回答
        val unreachableFlow = boot.startFlow()
        val unreachableResp = boot.submitStageRaw(
            unreachableFlow,
            mapOf("identifier" to USERNAME_LEADER, "password" to LEGACY_PASSWORD),
        )
        assertEquals(
            400,
            unreachableResp.status,
            "D9：未迁移成员登录不再 503，实际=${unreachableResp.status}: ${masked(unreachableResp.body.orEmpty())}",
        )
        assertEquals("invalid_credentials", unreachableResp.problemCode(json), "无本地凭证按普通凭据错误回答")
        assertFalse(unreachableResp.body.orEmpty().contains("access_token"), "不得下发 token")
    }

    // ================================ Order(12) ================================

    /**
     * S4 端到端见证（HR 签发一次性重置密码）：uiam_master + 隧道断开后，从未迁移的
     * leader 走 HR 签发 → 一次性密码登录 403 `password_change_required`（无令牌）→
     * `POST /v1/user/password/one-time/change` 204 → 旧一次性密码 / legacy 口令均不可
     * 再用 → 新密码登录 200。明文只在 201 响应出现一次，断言不携带口令本体。
     */
    fun hrIssuesOneTimePasswordAndForcedChangeCompletesFirstLogin() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to h.tenantA.spaceUuid)
        val leaderUuid = userUuidByExternalId(EXT_LEADER, aliceToken, spaceHeader)

        // HR 签发：201 {password, expires_at}（明文仅此一次）
        val issueResp = http.postJson(
            "/admv1/users/$leaderUuid/one-time-passwords",
            body = null,
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(201, issueResp.status, "POST one-time-passwords 应 201，实际=${issueResp.status}")
        val issued = issueResp.json(json)
        val oneTimePassword = issued.text("password")
        assertTrue(oneTimePassword.isNotBlank(), "签发响应必须携带一次性明文: ${masked(issueResp.body.orEmpty(), oneTimePassword)}")
        assertTrue(issued.text("expires_at").isNotBlank(), "签发响应必须携带 expires_at")

        // 一次性密码登录 → 403 password_change_required，无令牌、不计失败
        val pendingFlow = boot.startFlow()
        val pendingResp = boot.submitStageRaw(
            pendingFlow,
            mapOf("identifier" to USERNAME_LEADER, "password" to oneTimePassword),
        )
        pendingResp.assertProblem(json, 403, "password_change_required", "一次性密码登录被要求改密")
        pendingResp.assertProblemEnvelope(json, "一次性密码登录 403")
        assertFalse(pendingResp.body.orEmpty().contains("access_token"), "password_change_required 不得下发 token")

        // 改密：tenant_code + identifier + one_time_password + new_password → 204
        val changeResp = http.postJson(
            "/v1/user/password/one-time/change",
            mapOf(
                "tenant_code" to h.tenantA.code,
                "identifier" to USERNAME_LEADER,
                "one_time_password" to oneTimePassword,
                "new_password" to NEW_EMP_PASSWORD,
            ),
        )
        assertEquals(204, changeResp.status, "一次性密码改密应 204，实际=${changeResp.status}: ${masked(changeResp.body.orEmpty(), oneTimePassword)}")

        // 原一次性密码不可再用（标记清除 + 哈希替换）→ invalid_credentials
        val reusedFlow = boot.startFlow()
        val reusedResp = boot.submitStageRaw(
            reusedFlow,
            mapOf("identifier" to USERNAME_LEADER, "password" to oneTimePassword),
        )
        assertEquals(400, reusedResp.status, "旧一次性密码复用应 400，实际=${reusedResp.status}: ${masked(reusedResp.body.orEmpty(), oneTimePassword)}")
        assertEquals("invalid_credentials", reusedResp.problemCode(json), "旧一次性密码复用 → invalid_credentials")

        // legacy ERP 口令（旧路径）同样不可用
        val legacyFlow = boot.startFlow()
        val legacyResp = boot.submitStageRaw(
            legacyFlow,
            mapOf("identifier" to USERNAME_LEADER, "password" to LEGACY_PASSWORD),
        )
        assertEquals(400, legacyResp.status, "legacy 口令应 400，实际=${legacyResp.status}")
        assertEquals("invalid_credentials", legacyResp.problemCode(json), "legacy 口令 → invalid_credentials")

        // 新密码登录 → 200 + token（leader 从此可在无隧道环境登录）
        val newToken = boot.login(USERNAME_LEADER, NEW_EMP_PASSWORD)
        assertTrue(newToken.isNotBlank(), "新密码登录应签发 token")
    }

    // ================================ Order(13) ================================

    /**
     * 云端代理调用：sidecar 凭证被显式拒收（403）；租户用户 JWT → PDP → resolve-subject →
     * erp.proxy_invoke 隧道中继；应答帧（>8KB 入站大帧）完整穿越 WS 容器；审计落库可查。
     * 调用方为 emp-c——无任何同步角色的成员（role-less witness，评审恢复）：其本地口令
     * 来自 Order(8) 透传正向见证的 BCrypt 迁移（合法路径），证明无角色成员同样可经 PDP 调用。
     */
    fun cloudProxyInvokePassesPdpAndRelaysThroughTunnel() {
        // 重连隧道（重开新会话）
        tunnel = openTunnel(mintSidecarToken(requireClientId(), requireSecret()))

        // sidecar 凭证不得作为调用方
        val sidecarDenied = http.postJson(
            "/v1/bridge/sources/${requireSourceUuid()}/proxy-invoke",
            mapOf("operation" to "erp.invoicing.query", "risk_level" to "read"),
            bearer = mintSidecarToken(requireClientId(), requireSecret()),
        )
        sidecarDenied.assertProblem(json, 403, "bridge_source_forbidden", "sidecar 凭证调用 proxy-invoke")

        // 租户用户 JWT（emp-c：Order(8) 透传迁移后已能本地登录；无任何同步角色的 role-less witness）
        val empCToken = boot.login(USERNAME_EMP_C, LEGACY_PASSWORD)

        val invokeResp = http.postJson(
            "/v1/bridge/sources/${requireSourceUuid()}/proxy-invoke",
            mapOf(
                "operation" to PROXY_OPERATION,
                "risk_level" to "read",
                "args" to mapOf("invoice_id" to "E2E-INV-1"),
            ),
            bearer = empCToken,
        )
        assertEquals(200, invokeResp.status, "proxy-invoke 应 200，实际=${invokeResp.status}: ${invokeResp.body}")
        val invoked = invokeResp.json(json)
        assertEquals("true", invoked.text("allowed"), "PDP 应放行（动态工具 + 显式权限路径）: ${invokeResp.body}")
        assertEquals("200", invoked.text("status_code"), "adapter 应答 status_code 应原样透传")
        assertEquals("true", invoked.get("data").str("ok"), "adapter 应答 data.ok 应为 true")
        assertEquals(PROXY_REPORT, invoked.text("data.report"), "adapter 大载荷（>8KB）应完整穿越 WS 容器")

        // adapter 收到的 erp.proxy_invoke 帧：resolve-subject 换算出的 external_user_id 在 caller 里
        val frame = requireTunnel().awaitFrame(
            { it.str("type") == "rpc_request" && it.str("method") == METHOD_PROXY },
            timeoutMs = 10_000,
            scene = "erp.proxy_invoke 帧",
        )
        val framePayload = frame.get("payload")
        assertTrue(framePayload != null && framePayload.isObject, "erp.proxy_invoke 帧应携带 payload: $frame")
        assertEquals(PROXY_OPERATION, framePayload!!.str("operation"), "帧载荷 operation 应与请求一致")
        assertEquals(EXT_EMP_C, framePayload.get("caller").str("external_user_id"), "caller.external_user_id 应为 resolve-subject 换算的 ERP 外部 id")
        assertEquals("E2E-INV-1", framePayload.get("args").str("invoice_id"), "args 应原样透传到 adapter")

        // @Audited：sovereignty-transition 的 SECURITY 审计与 proxy-invoke 审计均可经 HTTP 查到
        // （超管 token 走系统级审计查询，跨租户可见。ERP_PROXY_INVOKE 已收编进
        // AuditActionEnum（复审修正），两条都用 action== 精确过滤；行内仍断言
        // action 字段精确等于动作名 + request_url 片段，断言强度不变）
        assertAudited(h.superAdminToken, "CONFIG_CHANGE", "/sovereignty-transition", "filter=action==CONFIG_CHANGE")
        assertAudited(h.superAdminToken, "ERP_PROXY_INVOKE", "/proxy-invoke", "filter=action==ERP_PROXY_INVOKE")
    }

    // ================================ Order(14) ================================

    /**
     * REQUIRE_APPROVAL 效果落库（Relay-1 缺陷回归，AC-06 触发器）：策略 effect 列宽
     * VARCHAR(10) 装不下 15 字符的 REQUIRE_APPROVAL，两库插入均 500（Data too long /
     * value too long）；列宽加宽后，ABAC 策略与 ACL 条目都应以 201/2xx 落库。
     *
     * 线上值断言按 Resp 契约（自由 String 原样回显存储名，relay-1 形态、SDK 镜像同源）：
     * 请求体传小写 `require_approval`（解析大小写不敏感），落库与回显为枚举名大写
     * `REQUIRE_APPROVAL`——精确匹配，不做 ignoreCase 放宽。
     */
    fun requireApprovalEffectPersistsOnAbacPolicyAndAclEntry() {
        val aliceToken = boot.login(h.tenantA.adminUsername, h.tenantA.adminPassword)
        val spaceHeader = mapOf("X-Space-Id" to h.tenantA.spaceUuid)

        // ABAC 策略：effect=require_approval + SpEL 金额条件 → 201 且 effect 原样回显
        val policyResp = http.postJson(
            "/admv1/abac-policies",
            mapOf(
                "name" to EFFECT_POLICY_NAME,
                "effect" to EFFECT_REQUEST_VALUE,
                "action" to EFFECT_ACTION_REFUND,
                "condition" to EFFECT_POLICY_CONDITION,
            ),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(
            201,
            policyResp.status,
            "POST /admv1/abac-policies（effect=require_approval）应 201，实际=${policyResp.status}: ${policyResp.body}",
        )
        val policy = policyResp.json(json)
        assertEquals(EFFECT_WIRE_VALUE, policy.text("effect"), "策略 effect 应回显存储值 REQUIRE_APPROVAL: ${policyResp.body}")
        assertEquals(EFFECT_POLICY_NAME, policy.text("name"), "策略名应回显: ${policyResp.body}")

        // 策略列表包含该策略
        val listResp = http.get(
            "/admv1/abac-policies?q=$EFFECT_POLICY_NAME&page=1&size=20",
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertEquals(200, listResp.status, "GET /admv1/abac-policies 应 200，实际=${listResp.status}: ${listResp.body}")
        val listed = listResp.json(json).get("data")
        assertTrue(listed != null && listed.isArray, "策略列表 data 应为数组: ${listResp.body}")
        assertTrue(
            listed!!.firstOrNull { it.str("name") == EFFECT_POLICY_NAME } != null,
            "策略列表应包含 $EFFECT_POLICY_NAME: ${listResp.body}",
        )

        // ACL 条目：effect=require_approval → 2xx，GET 读回 effect 原样
        val subjectUuid = userUuidByExternalId(EXT_EMP_A, aliceToken, spaceHeader)
        val aclResp = http.postJson(
            "/admv1/acl-entries",
            mapOf(
                "resource_type" to EFFECT_ACL_RESOURCE_TYPE,
                "resource_uuid" to EFFECT_ACL_RESOURCE_UUID,
                "subject_type" to "USER",
                "subject_uuid" to subjectUuid,
                "action" to EFFECT_ACTION_REFUND,
                "effect" to EFFECT_REQUEST_VALUE,
            ),
            bearer = aliceToken,
            headers = spaceHeader,
        )
        assertTrue(
            aclResp.status in 200..299,
            "POST /admv1/acl-entries（effect=require_approval）应 2xx，实际=${aclResp.status}: ${aclResp.body}",
        )
        val aclUuid = aclResp.json(json).text("uuid")
        assertTrue(aclUuid.isNotBlank(), "ACL 创建响应应携带 uuid: ${aclResp.body}")
        assertEquals(
            EFFECT_WIRE_VALUE,
            http.get("/admv1/acl-entries/$aclUuid", bearer = aliceToken, headers = spaceHeader).json(json).text("effect"),
            "ACL 条目读回 effect 应为存储值 REQUIRE_APPROVAL",
        )
    }

    // ================================ 私有辅助 ================================

    /** 期望的同步批次计数断言（未传字段默认 0）。 */
    private fun assertBatch(
        resp: E2eHttpClient.Resp,
        scene: String,
        entityType: String,
        created: Int = 0,
        updated: Int = 0,
        unchanged: Int = 0,
        skippedClaimed: Int = 0,
        acceptedCursor: String? = null,
    ) {
        assertEquals(200, resp.status, "$scene 应 200，实际=${resp.status}: ${resp.body}")
        val body = resp.json(json)
        assertEquals(entityType, body.text("entity_type"), "$scene entity_type 不匹配")
        assertEquals(created.toString(), body.text("counts.created"), "$scene counts.created 不匹配: ${resp.body}")
        assertEquals(updated.toString(), body.text("counts.updated"), "$scene counts.updated 不匹配: ${resp.body}")
        assertEquals(unchanged.toString(), body.text("counts.unchanged"), "$scene counts.unchanged 不匹配: ${resp.body}")
        assertEquals(skippedClaimed.toString(), body.text("counts.skipped_claimed"), "$scene counts.skipped_claimed 不匹配: ${resp.body}")
        assertEquals("0", body.text("counts.failed"), "$scene counts.failed 应为 0: ${resp.body}")
        assertTrue(body.get("failed").isArray && body.get("failed").isEmpty(), "$scene failed 明细应为空数组: ${resp.body}")
        if (acceptedCursor != null) {
            assertEquals(acceptedCursor, body.text("accepted_cursor"), "$scene accepted_cursor 不匹配")
        }
    }

    /** client_credentials 取 sidecar 机器 token（断言消息不携带响应体，防凭据外泄）。 */
    private fun mintSidecarToken(clientId: String, secret: String): String {
        val resp = http.postForm(
            "/oidc/token",
            form = mapOf("grant_type" to listOf("client_credentials")),
            basic = clientId to secret,
        )
        assertEquals(200, resp.status, "client_credentials 取 token 应 200，实际=${resp.status}")
        val accessToken = resp.json(json).text("access_token")
        assertTrue(accessToken.isNotBlank(), "client_credentials token 不应为空")
        return accessToken
    }

    /** bootstrap 共享 M2M 应用 token（隧道「绑错应用」负例用）。 */
    private fun mintMachineToken(clientId: String, secret: String): String = mintSidecarToken(clientId, secret)

    /** 原始 WS 升级请求（JDK HttpClient，不完成升级）：用于断言握手拒绝的 problem+json。 */
    private fun rawTunnelHandshake(sourceUuid: String, bearer: String?): E2eHttpClient.Resp {
        val url = "${E2eSuite.baseUrl}/v1/bridge/sources/$sourceUuid/tunnel"
        val wsKey = Base64.getEncoder().encodeToString(ByteArray(16) { (it + 7).toByte() })
        val builder = HttpRequest.newBuilder(URI.create(url))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Key", wsKey)
            .header("Sec-WebSocket-Version", "13")
            .GET()
        if (bearer != null) {
            builder.header("Authorization", "Bearer $bearer")
        }
        val response = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .build()
            .send(builder.build(), HttpResponse.BodyHandlers.ofString())
        return E2eHttpClient.Resp(response.statusCode(), response.headers(), response.body())
    }

    /** 建立 adapter 隧道会话（Spring StandardWebSocketClient + Bearer 握手）。 */
    private fun openTunnel(token: String): TunnelHandle {
        val handler = AdapterHandler()
        val headers = org.springframework.web.socket.WebSocketHttpHeaders()
        headers.add("Authorization", "Bearer $token")
        val url = E2eSuite.baseUrl.replaceFirst("http://", "ws://") +
            "/v1/bridge/sources/${requireSourceUuid()}/tunnel"
        val session = StandardWebSocketClient()
            .execute(handler, headers, URI.create(url))
            .get(15, TimeUnit.SECONDS)
        return TunnelHandle(handler, session)
    }

    /** 隧道适配器：记录全部入站帧；ping 自动回 pong；按方法应答三种 RPC；sync.writeback 记账。 */
    private inner class AdapterHandler : TextWebSocketHandler() {
        val received = ConcurrentLinkedQueue<JsonNode>()
        private val sendLock = Any()

        @Volatile
        private var session: WebSocketSession? = null

        override fun afterConnectionEstablished(session: WebSocketSession) {
            this.session = session
        }

        override fun afterConnectionClosed(session: WebSocketSession, status: CloseStatus) {
            this.session = null
        }

        override fun handleTextMessage(session: WebSocketSession, message: TextMessage) {
            val frame = runCatching { mapper.readTree(message.payload) }.getOrNull() ?: return
            received.add(frame)
            when (frame.str("type")) {
                "ping" -> sendJson(mapOf("type" to "pong", "timestamp" to nowIso()))
                "rpc_request" -> answerRpc(frame)
            }
        }

        private fun answerRpc(request: JsonNode) {
            val method = request.str("method")
            val rpcPayload: Map<String, Any?> = when (method) {
                METHOD_AUTH_VERIFY -> {
                    val password = request.get("payload").str("password")
                    mapOf("verified" to (password == LEGACY_PASSWORD))
                }
                METHOD_PROXY -> mapOf(
                    "status_code" to 200,
                    "headers" to emptyMap<String, Any?>(),
                    "data" to mapOf("ok" to true, "report" to PROXY_REPORT),
                )
                METHOD_WRITEBACK -> mapOf("applied" to true)
                else -> return // sync.trigger_pull 是纯通知，不回帧
            }
            sendJson(
                linkedMapOf(
                    "frame_id" to request.str("frame_id"),
                    "type" to "rpc_response",
                    "timestamp" to nowIso(),
                    "ok" to true,
                    "payload" to rpcPayload,
                ),
            )
        }

        private fun sendJson(body: Map<String, Any?>) {
            val ws = session ?: return
            synchronized(sendLock) {
                runCatching { ws.sendMessage(TextMessage(mapper.writeValueAsString(body))) }
            }
        }
    }

    /** 隧道句柄：入站帧有界轮询与计数、主动关闭。 */
    private inner class TunnelHandle(
        private val handler: AdapterHandler,
        private val session: WebSocketSession,
    ) {
        val frames: ConcurrentLinkedQueue<JsonNode> get() = handler.received

        fun sendText(text: String) {
            synchronized(handler) {
                session.sendMessage(TextMessage(text))
            }
        }

        fun awaitFrame(predicate: (JsonNode) -> Boolean, timeoutMs: Long, scene: String): JsonNode {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < deadline) {
                frames.firstOrNull(predicate)?.let { return it }
                Thread.sleep(POLL_INTERVAL_MS)
            }
            error("$scene 等待超时（${timeoutMs}ms）；期间入站帧=${frames.toList().map { it.str("type") + ":" + it.str("method") }}")
        }

        fun countFrames(predicate: (JsonNode) -> Boolean): Int = frames.count(predicate)

        fun close() {
            runCatching { session.close(CloseStatus.NORMAL) }
            // 等客户端侧 close 完成回调（服务端随后处理 onClose → 源离线）
            val deadline = System.currentTimeMillis() + 10_000
            while (session.isOpen && System.currentTimeMillis() < deadline) {
                Thread.sleep(POLL_INTERVAL_MS)
            }
        }
    }

    /**
     * 审计异步落库有界轮询：assert 出现 action 匹配且 request_url 含源端点片段的记录。
     *
     * [filterParam] 传 `filter=action==<动作名>`（动作均为 AuditActionEnum 成员，RSQL
     * 白名单精确过滤）。历史注：Task 12 首轮 bridge 以自由串写 ERP_PROXY_INVOKE，
     * `action==` 查询 400 invalid_parameter，只能退到 audit_type==SECURITY 行扫描；
     * 复审把该动作收编进枚举（写侧引用 [AuditActionEnum] 成员）后恢复统一直查。
     * 保留超时诊断（末次 status / 行数 / 非 200 body），防回归时只剩「没查到」。
     */
    private fun assertAudited(superAdminToken: String, action: String, urlFragment: String, filterParam: String) {
        val deadline = System.currentTimeMillis() + AUDIT_WAIT_MS
        var lastStatus = -1
        var lastSize = -1
        var lastNon200 = ""
        while (System.currentTimeMillis() < deadline) {
            val resp = http.get(
                "/sysv1/audit-logs?$filterParam&page=1&size=50",
                bearer = superAdminToken,
            )
            lastStatus = resp.status
            if (resp.status == 200) {
                val data = resp.json(json).get("data")
                if (data != null && data.isArray) {
                    lastSize = data.size()
                    val hit = data.firstOrNull { row ->
                        row.str("action") == action &&
                            row.str("request_url").contains(urlFragment) &&
                            row.str("request_url").contains(requireSourceUuid())
                    }
                    if (hit != null) {
                        assertEquals(action, hit.str("action"), "审计行 action 不匹配")
                        return
                    }
                }
            } else {
                lastNon200 = resp.body.orEmpty().take(200)
            }
            Thread.sleep(POLL_INTERVAL_MS)
        }
        error(
            "@Audited 审计（action=$action, url 含 $urlFragment, filter=$filterParam）" +
                "${AUDIT_WAIT_MS}ms 内未查到；末次 status=$lastStatus, 末次返回行数=$lastSize, " +
                "末次非 200 body=$lastNon200",
        )
    }

    private fun userUuidByExternalId(externalId: String, aliceToken: String, spaceHeader: Map<String, String>): String =
        http.get("/admv1/users/by-external-id?externalId=$externalId", bearer = aliceToken, headers = spaceHeader)
            .json(json).text("id")

    /** 用户详情 roles[].code 集合（显式循环，避免 JsonNode 上 Iterable 扩展解析歧义）。 */
    private fun roleCodesOf(userUuid: String, aliceToken: String, spaceHeader: Map<String, String>): Set<String> {
        val detail = http.get("/admv1/users/$userUuid", bearer = aliceToken, headers = spaceHeader).json(json)
        val codes = mutableSetOf<String>()
        val roles = detail.get("roles")
        if (roles != null && roles.isArray) {
            for (role in roles) {
                codes.add(role.str("code"))
            }
        }
        return codes
    }

    private fun orgUuidByCode(code: String, spaceHeader: Map<String, String>): String {
        // 树读取用超管 + tenantId、不带 A 租户 space 头（超管属系统租户，跨租户 space 头
        // 会被 SpaceContextFilter 拒；tenantId 参数已钉死目标租户。同 Order(5) 注释：
        // 租户管理员路径在 PG 500）
        val tree = http.get(
            "/admv1/organizations/tree?tenantId=${h.tenantA.uuid}",
            bearer = h.superAdminToken,
        ).json(json).get("data")
        return findNodeByCode(tree, code)?.str("id")
            ?: error("组织树中未找到 code=$code")
    }

    private fun findNodeByCode(node: JsonNode?, code: String): JsonNode? {
        if (node == null) return null
        if (node.isArray) {
            for (child in node) {
                findNodeByCode(child, code)?.let { return it }
            }
            return null
        }
        if (node.str("code") == code) return node
        return findNodeByCode(node.get("children"), code)
    }

    /** 收集组织树全部节点 code（先序遍历 children），供 ERP fixture 多重集断言用 */
    private fun collectTreeCodes(nodes: JsonNode?): List<String> {
        if (nodes == null || !nodes.isArray) return emptyList()
        val codes = mutableListOf<String>()
        for (node in nodes) {
            val code = node.str("code")
            if (code.isNotBlank()) codes += code
            codes += collectTreeCodes(node.get("children"))
        }
        return codes
    }

    /**
     * 含密响应体脱敏（秘密卫生）：显式秘密 + 已登记秘密（currentSecret/currentSecretB）
     * + JWT 形态令牌一律替换为 ***。实现见 [E2eSecretMasker]（独立支持类，可单测）；
     * 只影响断言失败消息，不影响断言取值。
     */
    private fun masked(body: String, vararg secrets: String): String =
        E2eSecretMasker.mask(body, *secrets, registered = listOfNotNull(currentSecret, currentSecretB))

    private fun JsonNode?.str(path: String): String {
        if (this == null) return ""
        var current: JsonNode = this
        for (segment in path.split(".")) {
            val next = current.get(segment) ?: return ""
            current = next
        }
        return when {
            current.isString -> current.stringValue()
            current.isBoolean -> current.booleanValue().toString()
            current.isNumber -> current.numberValue().toString()
            current.isValueNode -> current.toString()
            else -> ""
        }
    }

    private fun nowIso(): String = DateTimeFormatter.ISO_OFFSET_DATE_TIME.format(OffsetDateTime.now())

    private companion object {
        // 管理面 wire 常量
        const val SOURCE_TYPE_SIDECAR = "erp_sidecar"
        const val SOURCE_CODE_A = "erp-sidecar-a"
        const val SOURCE_CODE_B = "erp-sidecar-b"
        const val SECRET_MASK = "••••••••"

        // 隧道方法名（与 BridgeTunnelMethods wire 值一致）
        const val METHOD_AUTH_VERIFY = "auth.verify_password"
        const val METHOD_PROXY = "erp.proxy_invoke"
        const val METHOD_WRITEBACK = "sync.writeback"
        const val METHOD_TRIGGER_PULL = "sync.trigger_pull"

        // ERP 侧口令（adapter 只对该口令 verified=true）与 UIAM 侧编辑值
        const val LEGACY_PASSWORD = "Legacy#2024"
        const val UIAM_EDITED_NAME = "UIAM Edited Name"

        // Order(12) 一次性密码改密后的 leader 新密码（过默认空间密码策略）
        const val NEW_EMP_PASSWORD = "E2e#OneTime#4567"

        // ERP 侧实体标识（同前缀族，避免与其他场景对象碰撞）
        const val ORG_HQ_CODE = "erp-hq"
        const val ORG_RD_CODE = "erp-rd"
        const val EXT_ORG_HQ = "erp-org-hq"
        const val EXT_ORG_RD = "erp-org-rd"
        const val EXT_LEADER = "erp-leader"
        const val EXT_EMP_A = "erp-emp-a"
        const val EXT_EMP_B = "erp-emp-b"
        const val EXT_EMP_C = "erp-emp-c"
        const val EXT_WTB = "erp-wtb-1"
        const val USERNAME_LEADER = "erp.leader"
        const val USERNAME_EMP_A = "erp.emp.a"
        const val USERNAME_EMP_B = "erp.emp.b"
        const val USERNAME_EMP_C = "erp.emp.c"
        const val USERNAME_WTB = "erp.wtb.one"
        const val PERM_CODE = "erp:invoice:read"
        const val EXT_PERM = "erp-perm-invoice"
        const val SYNC_ROLE_CODE = "erp-manager"
        const val EXT_SYNC_ROLE = "erp-role-manager"
        const val NATIVE_ROLE_CODE = "erp-native-overlay"
        const val PROXY_OPERATION = "erp.invoicing.query"

        // Order(13) REQUIRE_APPROVAL 效果落库（Relay-1 缺陷回归 / AC-06 触发器）：
        // 请求值小写（解析大小写不敏感），Resp 契约原样回显存储的枚举名大写
        const val EFFECT_POLICY_NAME = "e2e-require-approval"
        const val EFFECT_REQUEST_VALUE = "require_approval"
        const val EFFECT_WIRE_VALUE = "REQUIRE_APPROVAL"
        const val EFFECT_ACTION_REFUND = "erp.order.refund"
        const val EFFECT_POLICY_CONDITION = "action.args.amount > 5000"
        const val EFFECT_ACL_RESOURCE_TYPE = "erp.order"
        // resource_uuid 落原生 uuid 列（PG uuid / MySQL char(36)）：必须是合法 uuid 字面量
        const val EFFECT_ACL_RESOURCE_UUID = "01a2e2e0-0000-7000-8000-000000000001"

        /** proxy-invoke 应答大载荷：800 × 21 字符 = 16,800 字符（> Tomcat WS 默认 8KB 文本缓冲） */
        val PROXY_REPORT: String = (0 until 800).joinToString("") { "bridge-e2e-row-%04d;".format(it) }

        /** 有界轮询步长与回写观察窗口（中继 5 秒轮询，负断言观察 > 1 个周期） */
        const val POLL_INTERVAL_MS = 200L
        const val WRITEBACK_POLL_MS = 5_000L
        const val OBSERVE_EXTRA_MS = 2_500L
        const val AUDIT_WAIT_MS = 15_000L

        // 乱序组织树第一轮：子部门先于父部门、leader 引用先于用户同步（pending 引用由修复阶段回填）
        val ORG_ITEMS_ROUND1: List<Map<String, Any?>> = listOf(
            mapOf(
                "external_id" to EXT_ORG_RD,
                "parent_external_id" to EXT_ORG_HQ,
                "code" to ORG_RD_CODE,
                "name" to "E2E R&D Dept",
                "leader_external_user_id" to EXT_LEADER,
                "sort_order" to 2,
                "status" to "active",
            ),
            mapOf(
                "external_id" to EXT_ORG_HQ,
                "code" to ORG_HQ_CODE,
                "name" to "E2E HQ",
                "sort_order" to 1,
                "status" to "active",
            ),
        )

        val USER_ITEMS_ROUND1: List<Map<String, Any?>> = listOf(
            mapOf(
                "external_id" to EXT_LEADER,
                "username" to USERNAME_LEADER,
                "display_name" to "ERP Leader",
                "email" to "erp-leader@e2e.local",
                "org_external_ids" to listOf(EXT_ORG_HQ),
                "primary_org_external_id" to EXT_ORG_HQ,
                "status" to "active",
            ),
            mapOf(
                "external_id" to EXT_EMP_A,
                "username" to USERNAME_EMP_A,
                "display_name" to "ERP Emp A",
                "org_external_ids" to listOf(EXT_ORG_RD),
                "primary_org_external_id" to EXT_ORG_RD,
                "status" to "active",
            ),
            mapOf(
                "external_id" to EXT_EMP_B,
                "username" to USERNAME_EMP_B,
                "display_name" to "ERP Emp B",
                "org_external_ids" to listOf(EXT_ORG_RD),
                "primary_org_external_id" to EXT_ORG_RD,
                "status" to "active",
            ),
            mapOf(
                "external_id" to EXT_EMP_C,
                "username" to USERNAME_EMP_C,
                "display_name" to "ERP Emp C",
                "org_external_ids" to listOf(EXT_ORG_RD),
                "primary_org_external_id" to EXT_ORG_RD,
                "status" to "active",
            ),
        )

        val PERMISSION_ITEMS: List<Map<String, Any?>> = listOf(
            mapOf(
                "external_id" to EXT_PERM,
                "code" to PERM_CODE,
                "name" to "E2E ERP Invoice Read",
                "type" to "api",
                "path" to "/erp/invoices",
                "method" to "GET",
            ),
        )

        val ROLE_ITEMS: List<Map<String, Any?>> = listOf(
            mapOf(
                "external_id" to EXT_SYNC_ROLE,
                "code" to SYNC_ROLE_CODE,
                "name" to "E2E ERP Manager",
                "description" to "synced from legacy ERP",
                "permission_codes" to listOf(PERM_CODE),
                "status" to "active",
            ),
        )

        val ASSIGNMENT_ITEMS: List<Map<String, Any?>> = listOf(
            mapOf(
                "external_id" to "erp-asn-leader",
                "user_external_id" to EXT_LEADER,
                "role_external_id" to EXT_SYNC_ROLE,
                "action" to "grant",
            ),
            mapOf(
                "external_id" to "erp-asn-emp-a",
                "user_external_id" to EXT_EMP_A,
                "role_external_id" to EXT_SYNC_ROLE,
                "action" to "grant",
            ),
        )

        /** 批次构造：附任务 uuid 与游标可选项 */
        private fun orgBatch(taskUuid: String?, items: List<Map<String, Any?>>, nextCursor: String? = null): Map<String, Any?> =
            batch("org", taskUuid, items, nextCursor)

        private fun userBatch(taskUuid: String?, items: List<Map<String, Any?>>, nextCursor: String? = null): Map<String, Any?> =
            batch("user", taskUuid, items, nextCursor)

        private fun permissionBatch(taskUuid: String?, items: List<Map<String, Any?>>, nextCursor: String? = null): Map<String, Any?> =
            batch("permission", taskUuid, items, nextCursor)

        private fun roleBatch(taskUuid: String?, items: List<Map<String, Any?>>, nextCursor: String? = null): Map<String, Any?> =
            batch("role", taskUuid, items, nextCursor)

        private fun roleAssignmentBatch(taskUuid: String?, items: List<Map<String, Any?>>, nextCursor: String? = null): Map<String, Any?> =
            batch("role_assignment", taskUuid, items, nextCursor)

        private fun batch(entityType: String, taskUuid: String?, items: List<Map<String, Any?>>, nextCursor: String?): Map<String, Any?> =
            buildMap<String, Any?> {
                if (taskUuid != null) put("sync_task_uuid", taskUuid)
                put("entity_type", entityType)
                if (nextCursor != null) put("next_cursor", nextCursor)
                put("items", items)
            }

        /** hybrid 阶段重推的用户负载：emp-b 保持 Order(7) 的禁用态（其余为 ERP 原负载） */
        private fun userItemsWithEmpBDisabled(): List<Map<String, Any?>> = USER_ITEMS_ROUND1.map { item ->
            if (item["external_id"] == EXT_EMP_B) {
                item + mapOf("status" to "disabled")
            } else {
                item
            }
        }
    }
}
