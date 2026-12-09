package net.uiam.agent.service.decision

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.slf4j.LoggerFactory
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.domain.entity.AgentToolEntity
import net.uiam.agent.repository.AgentToolRepository
import net.uiam.agent.security.DecisionProperties
import net.uiam.agent.security.McpAccessGuard
import net.uiam.agent.security.McpSecurityProperties
import net.uiam.agent.security.TenantRefResolver
import net.uiam.agent.service.ToolAuthorization
import net.uiam.agent.service.ToolAuthorizationService
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tools.jackson.databind.json.JsonMapper
import java.time.Instant
import java.util.UUID

/**
 * 决策流水线单元测试（spec §6 六步，纯单元不启 Spring）。
 *
 * - SecurityContextHolder 手工置 `JwtAuthenticationToken(jwt, authorities)`（决策端点
 *   位于标准 JWT 过滤链之后的运行时形态）；@AfterEach 清理防 ThreadLocal 泄漏。
 * - ToolAuthorizationService / TenantRefResolver 用手写 fake（覆写 open fun）；
 *   McpAccessGuard 用真实实例 + jOOQ MockConnection（requireAudience=true，仿 McpAccessGuardTest）。
 */
class DecisionServiceTest {

    // ========== fakes ==========

    /** 两条 SELECT：第 1 条查 application id，第 2 条查 (aic, aic_status, lifecycle_status)（仿 McpAccessGuardTest）。 */
    private class TwoStepProvider(
        private val appId: Long?,
        private val aicStatus: String?
    ) : MockDataProvider {
        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase()
            return when {
                sql.contains("identity_agent_identities") -> {
                    val t = net.uiam.db.tables.IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
                    val tpl = net.uiam.db.tables.AgentTemplates.AGENT_TEMPLATES
                    val result = DSL.using(SQLDialect.MYSQL)
                        .newResult(t.AIC, t.AIC_STATUS, t.LIFECYCLE_STATUS, t.SPACE_ID, t.AUTONOMY_LEVEL, t.BOUNDARY_OVERRIDE, tpl.BOUNDARY)
                    aicStatus?.let {
                        DSL.using(SQLDialect.MYSQL)
                            .newRecord(t.AIC, t.AIC_STATUS, t.LIFECYCLE_STATUS, t.SPACE_ID, t.AUTONOMY_LEVEL, t.BOUNDARY_OVERRIDE, tpl.BOUNDARY)
                            .apply {
                                set(t.AIC, "AIC-TEST-001")
                                set(t.AIC_STATUS, it)
                                set(t.LIFECYCLE_STATUS, "ACTIVE")
                                set(t.SPACE_ID, 0L)
                                set(t.AUTONOMY_LEVEL, "L1_SUPERVISED")
                                set(t.BOUNDARY_OVERRIDE, null)
                                set(tpl.BOUNDARY, null)
                            }
                            .let(result::add)
                    }
                    arrayOf(MockResult(if (aicStatus == null) 0 else 1, result))
                }
                sql.contains("authn_applications") -> {
                    val result = DSL.using(SQLDialect.MYSQL)
                        .newResult(net.uiam.db.tables.AuthnApplications.AUTHN_APPLICATIONS.ID)
                    appId?.let {
                        DSL.using(SQLDialect.MYSQL)
                            .newRecord(net.uiam.db.tables.AuthnApplications.AUTHN_APPLICATIONS.ID)
                            .apply { set(net.uiam.db.tables.AuthnApplications.AUTHN_APPLICATIONS.ID, it) }
                            .let(result::add)
                    }
                    arrayOf(MockResult(if (appId == null) 0 else 1, result))
                }
                else -> arrayOf(MockResult(0, null))
            }
        }
    }

    /** 仓储桩：evaluate 已被覆写，构造参数不会被用到。 */
    private class UnusedToolRepository : AgentToolRepository(
        DSL.using(SQLDialect.MYSQL),
        SnowflakeIdGenerator(0, Instant.EPOCH)
    )

    /**
     * ToolAuthorizationService fake：固定返回结果并记录调用（断言是否被触达、入参是否正确）。
     * 注意：父类被 kotlin-spring all-open 打开后子类也 open，属性不能带 private set。
     */
    private class FakeToolAuthorizationService(private val result: ToolAuthorization) :
        ToolAuthorizationService(UnusedToolRepository()) {
        var callCount = 0
        var lastTenantId: Long? = null
        var lastName: String? = null

        override fun evaluate(
            tenantId: Long,
            name: String,
            authorities: Collection<GrantedAuthority>
        ): ToolAuthorization {
            callCount++
            lastTenantId = tenantId
            lastName = name
            return result
        }
    }

    /** TenantRefResolver fake：任意 tenant_id 固定映射，不触库。 */
    private class FakeTenantRefResolver(private val uuid: String?) :
        TenantRefResolver(DSL.using(SQLDialect.MYSQL), DecisionProperties()) {
        override fun uuidOf(tenantId: Long): String? = uuid
    }

    // ========== helpers ==========

    /** 仿 McpAccessGuardTest.jwt()：默认 aud=[uiam-mcp]、人类主体（无 principal_type）。 */
    private fun jwt(
        aud: List<String>? = listOf("uiam-mcp"),
        principalType: String? = null,
        claims: Map<String, Any?> = emptyMap()
    ): Jwt = Jwt.withTokenValue("t")
        .header("alg", "RS256")
        .subject("sub-1")
        .issuedAt(Instant.now())
        .expiresAt(Instant.now().plusSeconds(60))
        .apply {
            aud?.let { audience(it) }
            principalType?.let { claim("principal_type", it) }
            claims.forEach { (key, value) -> value?.let { claim(key, it) } }
        }
        .build()

    /** 真实 McpAccessGuard + MockConnection（默认 REGISTERED = AIC 放行）。 */
    private fun guard(appId: Long? = 100L, aicStatus: String? = "REGISTERED"): McpAccessGuard =
        McpAccessGuard(
            DSL.using(MockConnection(TwoStepProvider(appId, aicStatus)), SQLDialect.MYSQL),
            McpSecurityProperties()
        )

    private fun service(
        toolAuthorizationService: ToolAuthorizationService,
        tenantRefResolver: TenantRefResolver = FakeTenantRefResolver("tenant-uuid-1"),
        decisionProperties: DecisionProperties = DecisionProperties(),
        mcpAccessGuard: McpAccessGuard = guard()
    ): DecisionService = DecisionService(
        mcpAccessGuard,
        toolAuthorizationService,
        tenantRefResolver,
        decisionProperties,
        McpSecurityProperties(),
        JsonMapper.builder().findAndAddModules().build()
    )

    /** 模拟标准 JWT 过滤链完成后的 SecurityContext 形态。 */
    private fun login(token: Jwt, vararg authorities: String) {
        SecurityContextHolder.getContext().authentication =
            JwtAuthenticationToken(token, authorities.map(::SimpleGrantedAuthority))
    }

    private fun input(
        body: String? = null,
        resourceHeader: String? = "uiam-mcp"
    ): DecisionInput = DecisionInput(
        originalPath = "/mcp/orders",
        originalMethod = "POST",
        resourceHeader = resourceHeader,
        body = body
    )

    private fun toolsCallBody(name: String) =
        """{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"$name"}}"""

    private fun tool(name: String = "search_orders"): AgentToolEntity = AgentToolEntity(
        id = 1L,
        tenantId = 1L,
        name = name,
        requiredPermission = null,
        status = 1
    )

    @BeforeEach
    fun setUp() {
        SecurityContextHolder.clearContext()
        RequestContext.clear()
    }

    @AfterEach
    fun tearDown() {
        SecurityContextHolder.clearContext()
        RequestContext.clear()
    }

    // ========== scenarios ==========

    @Test
    fun `unauthenticated context yields 401 TOKEN_MISSING`() {
        // SecurityContextHolder 清空（防御兜底：决策端点正常被过滤链保护，此处验证匿名不逃逸）
        val result = service(FakeToolAuthorizationService(ToolAuthorization.Allowed(tool())))
            .decide(input())

        assertFalse(result.allowed)
        assertEquals(401, result.httpStatus)
        assertEquals("TOKEN_MISSING", result.reason)
        assertNull(result.tool)
        // deny 只带 decision-id 头
        assertEquals(setOf(DecisionService.HEADER_DECISION_ID), result.injectHeaders.keys)
        assertEquals(result.decisionId, result.injectHeaders[DecisionService.HEADER_DECISION_ID])
    }

    @Test
    fun `aud mismatch yields 403 AUD_MISMATCH`() {
        // jwt aud=[uiam-mcp]，header indicator=orders-mcp → 不匹配
        login(jwt(aud = listOf("uiam-mcp")))
        val result = service(FakeToolAuthorizationService(ToolAuthorization.Allowed(tool())))
            .decide(input(resourceHeader = "orders-mcp"))

        assertFalse(result.allowed)
        assertEquals(403, result.httpStatus)
        assertEquals("AUD_MISMATCH", result.reason)
        assertNull(result.tool)
        assertEquals(setOf(DecisionService.HEADER_DECISION_ID), result.injectHeaders.keys)
    }

    @Test
    fun `suspended agent yields 403 AIC_SUSPENDED`() {
        login(jwt(principalType = "machine", claims = mapOf("client_id" to "agent-client")))

        val result = service(
            FakeToolAuthorizationService(ToolAuthorization.Allowed(tool())),
            mcpAccessGuard = guard(aicStatus = "SUSPENDED")
        ).decide(input())

        assertFalse(result.allowed)
        assertEquals(403, result.httpStatus)
        assertEquals("AIC_SUSPENDED", result.reason)
        assertNull(result.tool)
        assertEquals(setOf(DecisionService.HEADER_DECISION_ID), result.injectHeaders.keys)
    }

    @Test
    fun `tools_call with allowed tool returns 200 and inject headers`() {
        RequestContext.setTenantId(42L)
        val delegated = jwt(
            principalType = "machine",
            claims = mapOf(
                "client_id" to "agent-client",
                "act" to mapOf("sub" to "agent-1")
            )
        )
        val fake = FakeToolAuthorizationService(ToolAuthorization.Allowed(tool("search_orders")))
        login(delegated)

        val result = service(fake).decide(input(body = toolsCallBody("search_orders")))

        // 决策结果
        assertTrue(result.allowed)
        assertEquals(200, result.httpStatus)
        assertNull(result.reason)
        assertEquals("search_orders", result.tool)

        // 工具级判定确实触达 ToolAuthorizationService，且入参来自 RequestContext + body
        assertEquals(1, fake.callCount)
        assertEquals(42L, fake.lastTenantId)
        assertEquals("search_orders", fake.lastName)

        // 注入头齐全（UUID-only：tenant 头是 uuid 而非雪花 42）
        val headers = result.injectHeaders
        assertEquals(result.decisionId, headers[DecisionService.HEADER_DECISION_ID])
        assertEquals("tenant-uuid-1", headers[DecisionService.HEADER_TENANT])
        assertEquals("sub-1", headers[DecisionService.HEADER_SUBJECT])
        assertEquals("machine", headers[DecisionService.HEADER_PRINCIPAL_TYPE])
        assertEquals("agent-1", headers[DecisionService.HEADER_ACTOR])
        assertNotNull(headers[DecisionService.HEADER_ACT_CHAIN])
        // decision-id 必须是合法 uuid（非法格式时 fromString 抛出使测试失败）
        UUID.fromString(headers.getValue(DecisionService.HEADER_DECISION_ID))
    }

    @Test
    fun `permission denied tool call yields 403 and reason`() {
        RequestContext.setTenantId(42L)
        val fake = FakeToolAuthorizationService(
            ToolAuthorization.Denied(
                ToolAuthorizationService.REASON_PERMISSION_DENIED,
                "缺少工具权限: order:read",
                "order:read"
            )
        )
        login(jwt())

        val result = service(fake).decide(input(body = toolsCallBody("search_orders")))

        assertFalse(result.allowed)
        assertEquals(403, result.httpStatus)
        assertEquals("PERMISSION_DENIED", result.reason)
        assertEquals("search_orders", result.tool)
        assertEquals(1, fake.callCount)
        // deny 只带 decision-id 头
        assertEquals(
            mapOf(DecisionService.HEADER_DECISION_ID to result.decisionId),
            result.injectHeaders
        )
    }

    @Test
    fun `non tools_call method is token level allow`() {
        val fake = FakeToolAuthorizationService(ToolAuthorization.Allowed(tool()))
        login(jwt())

        val result = service(fake).decide(
            input(body = """{"jsonrpc":"2.0","method":"tools/list","id":1}""")
        )

        assertTrue(result.allowed)
        assertEquals(200, result.httpStatus)
        assertNull(result.tool)
        // 令牌级：不触达 ToolAuthorizationService
        assertEquals(0, fake.callCount)
    }

    @Test
    fun `malformed body falls back to token level`() {
        val fake = FakeToolAuthorizationService(ToolAuthorization.Allowed(tool()))
        login(jwt())

        // 若 decide() 对畸形 body 抛出任何异常，本行即失败（无异常抛出即通过）
        val result = service(fake).decide(input(body = "not-json"))

        assertTrue(result.allowed)
        assertNull(result.tool)
        assertEquals(0, fake.callCount)
    }

    @Test
    fun `act chain header is serialised when present`() {
        login(jwt(claims = mapOf("act" to mapOf("sub" to "agent-1"))))

        val result = service(FakeToolAuthorizationService(ToolAuthorization.Allowed(tool())))
            .decide(input())

        assertTrue(result.allowed)
        assertNull(result.tool)
        assertEquals("agent-1", result.injectHeaders[DecisionService.HEADER_ACTOR])
        val chain = result.injectHeaders[DecisionService.HEADER_ACT_CHAIN]
        assertNotNull(chain)
        assertTrue(chain!!.contains("agent-1"))
    }

    @Test
    fun `act chain header omitted when disabled`() {
        login(jwt(claims = mapOf("act" to mapOf("sub" to "agent-1"))))

        val result = service(
            FakeToolAuthorizationService(ToolAuthorization.Allowed(tool())),
            decisionProperties = DecisionProperties(includeActChain = false)
        ).decide(input())

        assertTrue(result.allowed)
        // actor 头不受开关影响；act-chain 头随开关省略
        assertEquals("agent-1", result.injectHeaders[DecisionService.HEADER_ACTOR])
        assertNull(result.injectHeaders[DecisionService.HEADER_ACT_CHAIN])
    }

    @Test
    fun `legacy act claim as json string still injects actor headers`() {
        // GW-0 缺陷兼容（防御路径锁定）：修复前签发的令牌 act 是 JSON 字符串而非 object，
        // 读侧必须解析回 Map 并照常注入 x-uiam-actor / x-uiam-act-chain
        val legacyAct = """{"sub":"agent-legacy","client_id":"agent-legacy","act":{"sub":"agent-1"}}"""
        login(jwt(claims = mapOf("act" to legacyAct)))

        val result = service(FakeToolAuthorizationService(ToolAuthorization.Allowed(tool())))
            .decide(input())

        assertTrue(result.allowed)
        assertEquals("agent-legacy", result.injectHeaders[DecisionService.HEADER_ACTOR])
        val chain = result.injectHeaders[DecisionService.HEADER_ACT_CHAIN]
        assertNotNull(chain)
        // act-chain 头保留完整多跳链（含嵌套 act）
        assertTrue(chain!!.contains("agent-legacy"))
        assertTrue(chain.contains("agent-1"))
    }

    @Test
    fun `unparsable act claim is treated as absent`() {
        // 解析不出 object（如 Kotlin Map.toString 形态的 {sub=agent-1}）→ fail-closed：无 actor 头
        login(jwt(claims = mapOf("act" to "{sub=agent-1}")))

        val result = service(FakeToolAuthorizationService(ToolAuthorization.Allowed(tool())))
            .decide(input())

        assertTrue(result.allowed)
        assertFalse(result.injectHeaders.containsKey(DecisionService.HEADER_ACTOR))
        assertFalse(result.injectHeaders.containsKey(DecisionService.HEADER_ACT_CHAIN))
    }

    @Test
    fun `tools_call without tenant context yields 403 TENANT_MISSING`() {
        // RequestContext 无租户（setUp 已 clear）：工具级判定无租户语境 → fail-closed
        val fake = FakeToolAuthorizationService(ToolAuthorization.Allowed(tool("search_orders")))
        login(jwt())

        val result = service(fake).decide(input(body = toolsCallBody("search_orders")))

        assertFalse(result.allowed)
        assertEquals(403, result.httpStatus)
        assertEquals("TENANT_MISSING", result.reason)
        assertEquals("search_orders", result.tool)
        // 租户语境先于权限判定，未触达 ToolAuthorizationService
        assertEquals(0, fake.callCount)
        assertEquals(setOf(DecisionService.HEADER_DECISION_ID), result.injectHeaders.keys)
    }

    @Test
    fun `inject headers are uuid only with no snowflake long values`() {
        // UUID-only 契约守卫（spec §11）：tools/call allow 路径的注入头不得出现雪花 Long
        RequestContext.setTenantId(42L)
        val tenantUuid = UUID.randomUUID().toString()
        login(jwt(claims = mapOf("act" to mapOf("sub" to "agent-1"))))

        val result = service(
            FakeToolAuthorizationService(ToolAuthorization.Allowed(tool("search_orders"))),
            tenantRefResolver = FakeTenantRefResolver(tenantUuid)
        ).decide(input(body = toolsCallBody("search_orders")))

        assertTrue(result.allowed)
        // 所有注入头 value 均非纯数字（tenant 头尤其不能是雪花 42）
        result.injectHeaders.values.forEach { value ->
            assertFalse(value.matches(Regex("\\d+")), "注入头出现纯数字值：$value")
        }
        // 特别锁定 x-uiam-tenant 是 uuid 形态（非法 uuid 会使 fromString 抛出令测试失败）
        assertEquals(tenantUuid, result.injectHeaders[DecisionService.HEADER_TENANT])
        assertEquals(
            tenantUuid,
            UUID.fromString(result.injectHeaders.getValue(DecisionService.HEADER_TENANT)).toString()
        )
    }

    @Test
    fun `delegated token injects principal-type machine not human default`() {
        // GW-1 缺陷回归：delegated token（act + principal_type=machine，sub=用户）此前因
        // exchange 产物丢 principal_type，注入头缺省回退 "human"，上游无法识别机器委托链。
        RequestContext.setTenantId(42L)
        val delegated = jwt(
            principalType = "machine",
            claims = mapOf(
                "client_id" to "agent-client",
                "act" to mapOf("sub" to "agent-client", "client_id" to "agent-client")
            )
        )
        login(delegated)

        val result = service(FakeToolAuthorizationService(ToolAuthorization.Allowed(tool())))
            .decide(input())

        assertTrue(result.allowed)
        // 主体准入（AIC）对 delegated 主体同样放行（REGISTERED），注入头如实反映机器主体
        assertEquals("machine", result.injectHeaders[DecisionService.HEADER_PRINCIPAL_TYPE])
        assertEquals("agent-client", result.injectHeaders[DecisionService.HEADER_ACTOR])
        assertEquals("sub-1", result.injectHeaders[DecisionService.HEADER_SUBJECT])
    }

    @Test
    fun `plain human token injects principal-type human default`() {
        // 非 exchange 的人类 token（无 principal_type claim）保持缺省 human 语义
        login(jwt())

        val result = service(FakeToolAuthorizationService(ToolAuthorization.Allowed(tool())))
            .decide(input())

        assertTrue(result.allowed)
        assertEquals("human", result.injectHeaders[DecisionService.HEADER_PRINCIPAL_TYPE])
    }

    @Test
    fun `audit line records act sub as actor and resolved indicator`() {
        // spec §8：审计行含 actor（jwt act.sub）与 indicator（三级解析终值，非原始头）
        val auditLogger = LoggerFactory.getLogger("UIAM_DECISION_AUDIT") as Logger
        val appender = ListAppender<ILoggingEvent>()
        appender.start()
        auditLogger.addAppender(appender)
        try {
            RequestContext.setTenantId(42L)
            login(
                jwt(
                    principalType = "machine",
                    claims = mapOf(
                        "client_id" to "agent-client",
                        "act" to mapOf("sub" to "agent-1")
                    )
                )
            )
            // x-uiam-resource 头缺省 → 走三级解析默认值 uiam-mcp
            service(FakeToolAuthorizationService(ToolAuthorization.Allowed(tool("search_orders"))))
                .decide(input(body = toolsCallBody("search_orders"), resourceHeader = null))
        } finally {
            auditLogger.detachAppender(appender)
        }

        val line = appender.list.single().formattedMessage
        assertTrue(line.contains("actor=agent-1"), line)
        assertTrue(line.contains("indicator=uiam-mcp"), line)
        // 头缺省时原始 resource 记 `-`，证明 indicator 来自解析兜底而非回显头
        assertTrue(line.contains("resource=-"), line)
    }
}
