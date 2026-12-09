package net.uiam.agent.toolprovider

import org.jooq.Field
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.kotlin.any
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.reset
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.springframework.context.ApplicationEventPublisher
import net.uiam.agent.toolprovider.domain.req.OrgMembersResolveReq
import net.uiam.agent.toolprovider.domain.resp.OrgMembersResolveResp
import net.uiam.authn.domain.model.ToolPepPolicy
import net.uiam.authz.service.ITenantPermissionService
import net.uiam.core.context.RequestContext
import net.uiam.db.tables.IdentityIdentities.IDENTITY_IDENTITIES
import net.uiam.db.tables.IdentityMemberships.IDENTITY_MEMBERSHIPS
import net.uiam.db.tables.OrgMembershipRelations.ORG_MEMBERSHIP_RELATIONS
import net.uiam.db.tables.OrgOrganizations.ORG_ORGANIZATIONS
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 运行面 `/v1/tool-providers/discover` 与 `/v1/tool-providers/org-members/resolve`
 * 单测（UTIS v1 Task 7）。
 *
 * 覆盖面（brief 三用例 + Task 7 实施注记）：
 * - 参数校验：`org_uuids` 空 / 超 200 → `VALIDATION_ERROR`（服务层直测）；
 * - 纯组装函数直测：uuid 规范化（trim/去空白/去重保序）+ 成员并集去重；
 * - **SQL 层（MockConnection 捕获真实执行语句，Task 14 双库实机兜底前的廉价断言）**：
 *   - 租户谓词钉在 **org 查询本身**（跨租户 org uuid 在第一步即落空）；
 *   - 未知/跨租户 org uuid 静默跳过（短路：绝不触碰 relations/memberships/identities）；
 *   - membership 查询 `tenant_id + status = 活跃 + deleted_at IS NULL` 全谓词在场；
 * - guard fail-closed：`tool_pep_policy.enabled != true` → 拒绝；
 * - discover：启用提供方映射到 Task 4 钉死的 item 字段面。
 *
 * 行数据流（fetch 映射正确性）不在 mock DSL 能力内，留给 Task 14 双库实机验证。
 *
 * @author UIAM Team
 */
class OrgMemberResolveQueryTest {

    private val repository = mock<ToolProviderRepository>()
    private val tenantPermissionService = mock<ITenantPermissionService>()
    private val eventPublisher = mock<ApplicationEventPublisher>()
    private val resolveQuery = mock<OrgMemberResolveQuery>()

    private lateinit var service: ToolProviderRuntimeService

    @BeforeEach
    fun setUp() {
        reset(repository, tenantPermissionService, eventPublisher, resolveQuery)
        service = ToolProviderRuntimeService(repository, tenantPermissionService, eventPublisher, resolveQuery)
        // 运行面 M2M 调用无租户上下文（EXCLUDE_PATHS），租户一律显式谓词——保持无上下文语义
        RequestContext.clear()
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    // ================================ 公共桩 ================================

    /** guard 解析出的 policy；`enabled=false` 模拟无 tool_pep_policy 凭证。 */
    private fun policy(enabled: Boolean = true): ToolPepPolicy = ToolPepPolicy(
        enabled = enabled,
        allowedProviderCodes = emptySet(),
        allowManifestSync = false,
        allowPdpDelegatedCheck = true,
        allowOutboundTokenBroker = false,
        acceptedResourceIndicators = emptySet(),
    )

    private fun assertThrowsProblem(block: () -> Unit): ProblemException {
        val ex = runCatching { block() }.exceptionOrNull()
        assertTrue(ex is ProblemException, "期望 ProblemException，实际: $ex")
        return ex as ProblemException
    }

    /**
     * 捕获每次执行的 SQL（小写、去反引号，照 `AppAccessPolicyRepositoryTest` 惯例），
     * 按表返回预置行（默认空结果）。
     */
    private class SqlCapturingProvider : MockDataProvider {
        val executedSqls = mutableListOf<String>()
        var orgRowIds: List<Long> = emptyList()
        var relationMembershipIds: List<Long> = emptyList()
        var membershipRows: List<Triple<Long, String?, Long?>> = emptyList()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase().replace("`", "")
            executedSqls += sql
            return when {
                sql.contains("from org_organizations") -> resultOf(ORG_ORGANIZATIONS.ID, orgRowIds)
                sql.contains("from org_membership_relations") ->
                    resultOf(ORG_MEMBERSHIP_RELATIONS.MEMBERSHIP_ID, relationMembershipIds)
                sql.contains("from identity_memberships") -> {
                    val m = IDENTITY_MEMBERSHIPS
                    val result = DSL.using(SQLDialect.MYSQL).newResult(m.ID, m.UUID, m.IDENTITY_ID)
                    membershipRows.forEach { (id, uuid, identityId) ->
                        result.add(DSL.using(SQLDialect.MYSQL).newRecord(m.ID, m.UUID, m.IDENTITY_ID).also {
                            it.set(m.ID, id)
                            it.set(m.UUID, uuid)
                            it.set(m.IDENTITY_ID, identityId)
                        })
                    }
                    arrayOf(MockResult(result.size, result))
                }
                else -> resultOf(IDENTITY_IDENTITIES.ID, emptyList())
            }
        }

        private fun <T> resultOf(field: Field<T>, values: List<T>): Array<MockResult> {
            val build = DSL.using(SQLDialect.MYSQL)
            val result = build.newResult(field)
            values.forEach { value ->
                result.add(build.newRecord(field).also { it.set(field, value) })
            }
            return arrayOf(MockResult(result.size, result))
        }
    }

    private fun newQuery(provider: SqlCapturingProvider): OrgMemberResolveQuery =
        OrgMemberResolveQuery(DSL.using(MockConnection(provider), SQLDialect.MYSQL))

    // ================================ 用例（brief 三用例） ================================

    @Test
    fun `more than 200 org uuids is rejected`() {
        val uuids = (1..201).map { "0196a5a1-0000-7000-8000-%012d".format(it) }
        assertThrowsProblem {
            service.resolveOrgMembers(1L, policy(), OrgMembersResolveReq(orgUuids = uuids))
        }
        verify(resolveQuery, never()).resolve(any(), any())

        // 空列表与全空白串等价空，同样拒绝
        assertThrowsProblem {
            service.resolveOrgMembers(1L, policy(), OrgMembersResolveReq(orgUuids = emptyList()))
        }
        assertThrowsProblem {
            service.resolveOrgMembers(1L, policy(), OrgMembersResolveReq(orgUuids = listOf("  ", "")))
        }
        verify(resolveQuery, never()).resolve(any(), any())
    }

    @Test
    fun `resolve only unions active members of the current tenant`() {
        // 纯组装函数直测（brief 指定口径）：并集去重、保序、无自然人行（服务账号）跳过身份 uuid
        val resp = OrgMemberResolveQuery.assembleMembers(
            listOf(
                OrgMemberResolveQuery.MemberRow(11L, "mem-uuid-1", 21L, "id-uuid-1"),
                OrgMemberResolveQuery.MemberRow(11L, "mem-uuid-1", 21L, "id-uuid-1"), // 同行重复
                OrgMemberResolveQuery.MemberRow(12L, "mem-uuid-2", 21L, "id-uuid-1"), // 一人多岗：membership 增、identity 不增
                OrgMemberResolveQuery.MemberRow(13L, "mem-uuid-3", null, null), // 服务账号无自然人
            ),
        )
        assertEquals(listOf("id-uuid-1"), resp.identityUuids, "identity uuid 并集去重")
        assertEquals(listOf("mem-uuid-1", "mem-uuid-2", "mem-uuid-3"), resp.membershipUuids, "membership uuid 并集去重")

        // uuid 规范化：trim、去空白、去重、保序
        assertEquals(
            listOf("a", "b"),
            OrgMemberResolveQuery.normalizeOrgUuids(listOf(" a ", "b", "", "a", "   ")),
        )

        // 空输入短路：不做任何 SQL
        val provider = SqlCapturingProvider()
        val query = newQuery(provider)
        assertEquals(
            OrgMembersResolveResp(identityUuids = emptyList(), membershipUuids = emptyList()),
            query.resolve(1L, emptyList()),
        )
        assertEquals(0, provider.executedSqls.size)
    }

    @Test
    fun `caller without enabled tool pep policy is rejected`() {
        assertThrowsProblem {
            service.resolveOrgMembers(1L, policy(enabled = false), OrgMembersResolveReq(orgUuids = listOf("org-uuid")))
        }
        verify(resolveQuery, never()).resolve(any(), any())
    }

    // ================================ SQL 层断言（Mock DSL 捕获真实语句） ================================

    @Test
    fun `cross tenant org uuid is tenant filtered at the org lookup and skips all later queries`() {
        // org 查询带租户谓词落空（跨租户/未知 uuid 场景）→ 静默空并集，
        // 绝不触碰 relations/memberships/identities（跨租户探测面短路）
        val provider = SqlCapturingProvider()
        val query = newQuery(provider)

        val resp = query.resolve(1L, listOf("foreign-or-unknown-uuid"))

        assertEquals(emptyList<String>(), resp.identityUuids)
        assertEquals(emptyList<String>(), resp.membershipUuids)
        assertEquals(1, provider.executedSqls.size, "org 落空后必须短路，不追发后续查询")

        val orgSql = provider.executedSqls[0]
        assertTrue(orgSql.contains("from org_organizations"), orgSql)
        assertTrue(orgSql.contains("org_organizations.tenant_id = ?"), "租户谓词必须钉在 org 查询本身: $orgSql")
        assertTrue(orgSql.contains("org_organizations.deleted_at is null"), orgSql)
        assertTrue(orgSql.contains("org_organizations.uuid in (?)"), orgSql)
    }

    @Test
    fun `membership lookup is tenant predicated and active only`() {
        val provider = SqlCapturingProvider()
        provider.orgRowIds = listOf(501L) // org 命中（本租户）
        val query = newQuery(provider)

        // relations 空 → 并集空（合法 org、无成员）；两条 SQL 谓词钉住 + 短路
        val resp = query.resolve(1L, listOf("org-uuid"))

        assertEquals(emptyList<String>(), resp.identityUuids)
        assertEquals(emptyList<String>(), resp.membershipUuids)
        assertEquals(2, provider.executedSqls.size, "relations 落空后不再追发 membership/identity 查询")

        val relationSql = provider.executedSqls[1]
        assertTrue(relationSql.contains("from org_membership_relations"), relationSql)
        assertTrue(relationSql.contains("org_membership_relations.tenant_id = ?"), "关系查询必须带租户谓词: $relationSql")
        assertTrue(relationSql.contains("org_membership_relations.org_id in (?)"), relationSql)

        // relations 命中 → membership 查询三谓词齐全（tenant + 活跃 status + 未软删）
        provider.relationMembershipIds = listOf(61L)
        provider.executedSqls.clear()
        query.resolve(1L, listOf("org-uuid"))
        assertEquals(3, provider.executedSqls.size)

        val membershipSql = provider.executedSqls[2]
        assertTrue(membershipSql.contains("from identity_memberships"), membershipSql)
        assertTrue(membershipSql.contains("identity_memberships.tenant_id = ?"), "成员查询必须带租户谓词: $membershipSql")
        assertTrue(membershipSql.contains("identity_memberships.status = ?"), "只取活跃成员: $membershipSql")
        assertTrue(membershipSql.contains("identity_memberships.deleted_at is null"), membershipSql)
        assertTrue(membershipSql.contains("identity_memberships.id in (?)"), membershipSql)
    }

    @Test
    fun `identity uuid lookup is id keyed without tenant predicate and skips when no person identity`() {
        // memberships 命中但 identity_id 缺失（服务账号）→ 不追发 identity 查询
        val provider = SqlCapturingProvider()
        provider.orgRowIds = listOf(501L)
        provider.relationMembershipIds = listOf(61L)
        provider.membershipRows = listOf(Triple(61L, "mem-uuid-61", null))
        val query = newQuery(provider)

        val resp = query.resolve(1L, listOf("org-uuid"))

        assertEquals(listOf("mem-uuid-61"), resp.membershipUuids)
        assertEquals(emptyList<String>(), resp.identityUuids)
        assertEquals(3, provider.executedSqls.size)

        // memberships 命中自然人 → 第 4 步 identity 查询：按 id 反查 uuid，
        // 仅 deleted_at 过滤，**无租户谓词**（identity_identities 是全局人员表，tenant_id 恒 0）
        provider.membershipRows = listOf(Triple(61L, "mem-uuid-61", 71L))
        provider.executedSqls.clear()
        query.resolve(1L, listOf("org-uuid"))
        assertEquals(4, provider.executedSqls.size)

        val identitySql = provider.executedSqls[3]
        assertTrue(identitySql.contains("from identity_identities"), identitySql)
        assertTrue(identitySql.contains("identity_identities.id in (?)"), identitySql)
        assertTrue(identitySql.contains("identity_identities.deleted_at is null"), identitySql)
        assertTrue(
            !identitySql.contains("identity_identities.tenant_id"),
            "全局人员表反查绝不携带租户谓词（tenant_id 恒 0）: $identitySql",
        )
    }

    // ================================ discover ================================

    @Test
    fun `discover maps enabled providers into the pinned item field set`() {
        val provider = ToolProviderRecord(
            id = 10L,
            uuid = "prov-uuid-10",
            tenantId = 1L,
            code = "acme",
            displayName = "Acme",
            providerType = "legacy_bridge",
            resourceIndicator = "https://tools.example.com/acme",
            mcpEndpoint = "https://mcp.example.com/acme",
            restBaseUrl = "https://rest.example.com/acme",
            pepApplicationId = 999L, // 内部 id：绝不出网（item 字段面不含）
            manifestHash = "hash", // 内部字段：绝不出网
        )
        val zeroTool = ToolProviderRecord(
            id = 11L,
            uuid = "prov-uuid-11",
            tenantId = 1L,
            code = "feishu",
            displayName = "Feishu",
            providerType = "outbound_gateway",
            resourceIndicator = "https://tools.example.com/feishu",
        )
        whenever(repository.pageEnabledWithToolCount(1L)).thenReturn(
            listOf(
                ToolProviderRepository.EnabledProviderToolCount(provider, 3L),
                ToolProviderRepository.EnabledProviderToolCount(zeroTool, 0L),
            ),
        )

        val resp = service.discover(1L)

        assertEquals(2, resp.data.size)
        val first = resp.data[0]
        assertEquals("acme", first.code)
        assertEquals("Acme", first.displayName)
        assertEquals("legacy_bridge", first.providerType)
        assertEquals("https://tools.example.com/acme", first.resourceIndicator)
        assertEquals("https://mcp.example.com/acme", first.mcpEndpoint)
        assertEquals("https://rest.example.com/acme", first.restBaseUrl)
        assertEquals(3L, first.toolCount)
        val second = resp.data[1]
        assertEquals("feishu", second.code)
        assertEquals(0L, second.toolCount, "零工具提供方照常出现，toolCount=0")
        assertEquals(null, second.mcpEndpoint)
    }
}
