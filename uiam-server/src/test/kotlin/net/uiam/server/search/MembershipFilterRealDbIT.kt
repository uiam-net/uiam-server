package net.uiam.server.search

import liquibase.Liquibase
import liquibase.database.DatabaseFactory
import liquibase.database.jvm.JdbcConnection
import liquibase.resource.ClassLoaderResourceAccessor
import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import net.uiam.core.domain.enums.ErrorCodeEnum
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.assertThrows
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.service.bridge.RoleUuidResolverImpl
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.search.MembershipAttributeRsqlSpecs
import net.uiam.core.search.MembershipRsqlFilterAdapter
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.sql.Connection
import java.sql.DriverManager
import java.time.Instant
import java.time.LocalDateTime

/**
 * GET users filter（users/search 收敛 Stage B）真实双库集成验证——补渲染层单测声明的
 * DB coverage gap：方言语义（PG `->>`/`@>`/`ilike` vs MySQL `json_unquote(json_extract)`/
 * `json_contains`）必须在真实 MySQL / PostgreSQL 上执行通过。
 *
 * 运行方式（按需提供 JDBC URL，指向**空库**——本测试做全量 Liquibase fresh migrate）：
 * ```
 * UIAM_IT_JDBC_URL='jdbc:postgresql://127.0.0.1:5432/uiam_it?currentSchema=public&stringtype=unspecified' \
 * UIAM_IT_DB_USER=postgres UIAM_IT_DB_PASSWORD=... \
 *   ./gradlew :uiam-server:test --tests "net.uiam.server.search.MembershipFilterRealDbIT"
 * ```
 * 未提供环境变量时整体跳过（assumption skipped），常规 `./gradlew test` 不受影响。
 *
 * 验证路径 = 生产代码路径（无 mock）：Liquibase 全量建库 → 纯 JDBC 种子 →
 * [MembershipAttributeRsqlSpecs.specsFor]（真实 [AttributeRepository]/[RoleRepository] 查询）
 * → [MembershipRsqlFilterAdapter.parse] → [MembershipRepository.pageMembershipsBySpaceFilter]。
 *
 * 覆盖的语法规格 v1 语义（每条在两个方言上断言**同一**结果集；2026-10-04 fix-1 修齐初版实测发现的
 * 两处双方言分歧后，本类即口径回归护栏）：
 * 1. multiselect contains-any：`<uuid>=in=(…)`（键缺失行不命中，双方言一致）；
 *    contains-none：`<uuid>=out=(…)`（键缺失行计「不包含」命中——fix-1 经 MySQL coalesce 守卫
 *    对齐 PG；extensions 整体 NULL 行三值落空，双方言一致）；
 * 2. TEXT 空语义：`==null` = 文档 NULL ∨ 键缺失 ∨ 提取 IS NULL ∨ 提取 in ('null','','[]')——
 *    JSON 空串 ''、显式 JSON null、字面 "null" 字符串均计空（fix-1 前 '' 漏计、显式 null 分歧）；
 *    `!=null` 恒为精确补集；
 * 3. 跨字段 OR（静态 selector + 属性 uuid）：保守装配路径 + likeIgnoreCase；
 * 4. role_uuid 伪字段：`==` / `=in=`（EXISTS authz_subject_roles）+ 未知角色 400；
 * 5. round-2 加宽算子（静态白名单对齐条件树矩阵）：username `=in=`；role_uuid `!=`/`=out=`（NOT EXISTS，
 *    含「已解析但零分配角色」的恒真路径）。
 *
 * @author UIAM Team
 * @since 2026-10-04
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class MembershipFilterRealDbIT {

    // ================================ 固定种子 ID（远离雪花区间） ================================

    private val tenantId = 9900000001L
    private val spaceId = 9900000002L

    private val textFieldId = 9900000103L
    private val multiFieldId = 9900000102L
    private val textUuid = "01990000-0000-7000-8000-000000000103"
    private val multiUuid = "01990000-0000-7000-8000-000000000102"

    private val optBlueUuid = "01990000-0000-7000-8000-000000000301"
    private val optGreenUuid = "01990000-0000-7000-8000-000000000302"
    private val optRedUuid = "01990000-0000-7000-8000-000000000303"

    private val roleItId = 9900000200L
    private val roleItUuid = "01990000-0000-7000-8000-000000000200"
    private val roleEmptyId = 9900000201L
    private val roleEmptyUuid = "01990000-0000-7000-8000-000000000201"

    private lateinit var conn: Connection
    private lateinit var dsl: DSLContext
    private lateinit var crypto: net.uiam.core.crypto.UiamCryptoService
    private lateinit var membershipRepository: MembershipRepository
    private lateinit var specsAssembler: MembershipAttributeRsqlSpecs

    // ================================ 装配：fresh migrate + 种子 ================================

    @BeforeAll
    fun setUp() {
        val url = System.getenv("UIAM_IT_JDBC_URL") ?: System.getProperty("uiam.it.jdbcUrl")
        assumeTrue(!url.isNullOrBlank(), "UIAM_IT_JDBC_URL 未提供，跳过真实库集成验证")
        val user = System.getenv("UIAM_IT_DB_USER") ?: System.getProperty("uiam.it.user") ?: "root"
        val password = System.getenv("UIAM_IT_DB_PASSWORD") ?: System.getProperty("uiam.it.password") ?: ""

        conn = DriverManager.getConnection(url, user, password)

        // 全量 Liquibase fresh migrate（空库 → 完整 schema + 种子，双库分支由 dbms preconditions 分派）
        val database = DatabaseFactory.getInstance().findCorrectDatabaseImplementation(JdbcConnection(conn))
        Liquibase("db/changelog/db.changelog-master.yaml", ClassLoaderResourceAccessor(), database).update("")
        conn.autoCommit = true

        val dialect = if (url.startsWith("jdbc:postgresql")) SQLDialect.POSTGRES else SQLDialect.MYSQL
        // 与生产 unilibs-jooq-starter 安全网同款关键 Settings（renderNameCase=LOWER：
        // jOOQ 代码生成折叠成大写标识符，PG 下不转小写会命中 relation "X" does not exist）
        val settings = org.jooq.conf.Settings()
            .withRenderNameCase(org.jooq.conf.RenderNameCase.LOWER)
            .withAttachRecords(true)
            .withUpdatablePrimaryKeys(true)
        dsl = DSL.using(conn, dialect, settings)

        val idGen = SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z"))
        val attributeRepository =
            net.uiam.metadata.attribute.repository.AttributeRepository(dsl, idGen)
        val roleResolver = RoleUuidResolverImpl(RoleRepository(dsl))
        // 等保 P2：email/phone 盲索引经静态 holder 取用——IT 内注入固定测试密钥（非生产密钥；
        // 测试夹具不跨模块共享，此处就地构造 32 字节确定性密钥）
        crypto = net.uiam.core.crypto.UiamCryptoService(
            java.util.Arrays.copyOfRange(ByteArray(64) { it.toByte() }, 0, 32),
            java.util.Arrays.copyOfRange(ByteArray(64) { it.toByte() }, 32, 64),
        )
        net.uiam.core.crypto.UiamCryptoHolder.set(crypto)
        membershipRepository = MembershipRepository(dsl, idGen, crypto)
        specsAssembler = MembershipAttributeRsqlSpecs(dsl, attributeRepository, roleResolver)

        seed()
    }

    private fun exec(sql: String, vararg params: Any?) {
        conn.prepareStatement(sql).use { ps ->
            params.forEachIndexed { i, v -> ps.setObject(i + 1, v) }
            ps.executeUpdate()
        }
    }

    private fun seed() {
        // 幂等：先清本租户/空间的种子行（重跑安全——migrate 完成但种子已存在的库不重复插）
        exec("DELETE FROM authz_subject_roles WHERE tenant_id = ?", tenantId)
        exec("DELETE FROM metadata_attribute_options WHERE tenant_id = ?", tenantId)
        exec("DELETE FROM metadata_attributes WHERE tenant_id = ?", tenantId)
        exec("DELETE FROM identity_memberships WHERE tenant_id = ?", tenantId)
        exec("DELETE FROM authz_roles WHERE tenant_id = ?", tenantId)

        val now = LocalDateTime.of(2026, 10, 4, 10, 0)

        // 角色（resolver 真实路径：authz_roles uuid → id）
        fun role(id: Long, uuid: String, code: String, name: String) = exec(
            "INSERT INTO authz_roles (id, uuid, tenant_id, code, name, type, level, is_builtin, status, created_by, updated_by, created_at, updated_at) " +
                "VALUES (?,?,?,?,?,'custom',0,false,1,1,1,?,?)",
            id, uuid, tenantId, code, name, now, now
        )
        role(roleItId, roleItUuid, "it_role", "IT角色")
        role(roleEmptyId, roleEmptyUuid, "empty_role", "空角色")

        // 成员（extensions key = f_<属性雪花id>）
        fun user(id: Long, username: String, extensions: String?) = exec(
            "INSERT INTO identity_memberships (id, tenant_id, space_id, username, status, extensions, created_at, updated_at) " +
                "VALUES (?,?,?,?,1,?,?,?)",
            id, tenantId, spaceId, username, extensions, now, now
        )
        user(9900001001, "alice", """{"f_9900000102": ["blue"], "f_9900000103": "北京"}""")
        user(9900001002, "bob", """{"f_9900000102": ["green"], "f_9900000103": "上海"}""")
        user(9900001003, "carol", """{"f_9900000102": ["blue", "green"], "f_9900000103": ""}""")
        user(9900001004, "dave", null) // extensions 整体 NULL
        user(9900001005, "eve", """{"f_9900000102": [], "f_9900000103": "null"}""") // 空数组 + 字面 "null" 字符串
        user(9900001006, "frank", """{"f_9900000103": "[]"}""") // TEXT 空数组 + 无 multi 键
        user(9900001007, "heidi", """{"f_9900000103": null}""") // 显式 JSON null 值（键存在）——空语义边界

        // filterable 扩展属性（text + multiselect）
        exec(
            "INSERT INTO metadata_attributes (id, uuid, tenant_id, space_id, field_key, display_name, category, value_type, required, filterable, list_visible, source, object_type, sort_order, created_by, created_at, updated_at) " +
                "VALUES (?,?,?,?,?,'文本字段','custom','text',false,true,true,'custom','USER',0,1,?,?)",
            textFieldId, textUuid, tenantId, spaceId, "it_text", now, now
        )
        exec(
            "INSERT INTO metadata_attributes (id, uuid, tenant_id, space_id, field_key, display_name, category, value_type, required, filterable, list_visible, source, object_type, sort_order, created_by, created_at, updated_at) " +
                "VALUES (?,?,?,?,?,'多选字段','custom','multiselect',false,true,true,'custom','USER',1,1,?,?)",
            multiFieldId, multiUuid, tenantId, spaceId, "it_multi", now, now
        )

        // multiselect 选项（option_value 为稳定引用值）
        fun option(id: Long, uuid: String, label: String, value: String) = exec(
            "INSERT INTO metadata_attribute_options (id, uuid, tenant_id, space_id, field_id, option_label, option_value, sort_order, created_by, created_at, updated_at) " +
                "VALUES (?,?,?,?,?,?,?,0,1,?,?)",
            id, uuid, tenantId, spaceId, multiFieldId, label, value, now, now
        )
        option(9900000301L, optBlueUuid, "蓝色", "blue")
        option(9900000302L, optGreenUuid, "绿色", "green")
        option(9900000303L, optRedUuid, "红色", "red")

        // 角色分配：alice / carol → it_role（subject_id 与 user_id 同为 membership id）
        fun assignment(id: Long, userId: Long) = exec(
            "INSERT INTO authz_subject_roles (id, tenant_id, subject_type, subject_id, user_id, role_id, space_id, source_type, created_at, updated_at) " +
                "VALUES (?,?, 'USER', ?,?,?,?,'DIRECT',?,?)",
            id, tenantId, userId, userId, roleItId, spaceId, now, now
        )
        assignment(9900000401L, 9900001001L)
        assignment(9900000402L, 9900001003L)
    }

    // ================================ 执行路径（生产同款） ================================

    /** 与 SpaceMembershipController.listUsers 同款装配：specsFor → parse → pageMembershipsBySpaceFilter。 */
    private fun usernamesFor(filter: String?): Set<String> {
        val specs = specsAssembler.specsFor(tenantId, spaceId, filter)
        val extra = MembershipRsqlFilterAdapter.parse(filter, specs)
        val page = membershipRepository.pageMembershipsBySpaceFilter(
            spaceId = spaceId,
            extraCondition = extra,
            orderBy = MembershipRsqlFilterAdapter.sort(null),
            pageNum = 1,
            pageSize = 20,
        )
        return page.data.mapNotNull { it.username }.toSet()
    }

    // ================================ 0. 基线 ================================

    @Test
    fun `no filter returns all seven active members`() {
        assertEquals(
            setOf("alice", "bob", "carol", "dave", "eve", "frank", "heidi"),
            usernamesFor(null)
        )
    }

    // ================================ 1. multiselect contains-any / contains-none ================================

    @Test
    fun `multiselect in is contains-any`() {
        // contains-any（=in=）对键缺失行（frank/heidi 无 multi 键）不命中——双方言一致（=out= 修齐后
        // 唯一保留的键缺失口径：无键 = 无值 = 不包含任一），extensions 文档 NULL（dave）同样不命中
        assertEquals(
            setOf("alice", "bob", "carol"),
            usernamesFor("$multiUuid=in=($optBlueUuid,$optGreenUuid)")
        )
    }

    @Test
    fun `multiselect out includes missing-key rows on both dialects`() {
        // =out=（逐值 not-contains 的 AND）键缺失行计「不包含」→ frank/heidi 命中（双方言一致；
        // MySQL 旧实现 json_contains 缺路径返 NULL 会落空，fix-1 经 coalesce 守卫对齐 PG）；
        // extensions 整体 NULL（dave）三值落空（NOT(NULL) 仍 NULL，双方言一致）；空数组（eve）命中
        assertEquals(
            setOf("eve", "frank", "heidi"),
            usernamesFor("$multiUuid=out=($optBlueUuid,$optGreenUuid)")
        )
    }

    // ================================ 2. TEXT 空语义 ================================

    @Test
    fun `text null covers null-doc missing-key empty-string empty-array and explicit null`() {
        // fix-1 后空语义（双方言一致）= extensions IS NULL ∨ 键缺失 ∨ 提取 IS NULL ∨ 提取 in ('null','','[]')：
        // carol('')/dave(文档 NULL)/eve(字面 "null" 字符串)/frank('[]')/heidi(显式 JSON null) 全命中；
        // alice/bob 非空值不命中
        assertEquals(
            setOf("carol", "dave", "eve", "frank", "heidi"),
            usernamesFor("$textUuid==null")
        )
    }

    @Test
    fun `text notnull is the exact complement of null`() {
        // !=null 恒为 ==null 精确补集（fix-1 前显式 JSON null 行双方言或三值落空或分歧）：
        // 仅 alice(北京)/bob(上海) 两个真非空值命中
        assertEquals(setOf("alice", "bob"), usernamesFor("$textUuid!=null"))
    }

    // ================================ 3. 跨字段 OR（静态 + 属性 selector，保守装配路径） ================================

    @Test
    fun `cross field or mixes static selector and attribute uuid`() {
        // username==alice OR text contains 海 → alice（静态）+ bob（上海）
        assertEquals(setOf("alice", "bob"), usernamesFor("username==alice,$textUuid==*海*"))
    }

    // ================================ 4. role_uuid 伪字段 ================================

    @Test
    fun `role uuid eq filters via exists`() {
        assertEquals(setOf("alice", "carol"), usernamesFor("role_uuid==$roleItUuid"))
    }

    @Test
    fun `role uuid in unions exists across roles`() {
        assertEquals(
            setOf("alice", "carol"),
            usernamesFor("role_uuid=in=($roleItUuid,$roleEmptyUuid)")
        )
    }

    @Test
    fun `unknown role uuid rejected`() {
        val unknown = "01990000-0000-7000-8000-000000000999"
        val ex = assertThrows<ProblemException> { usernamesFor("role_uuid==$unknown") }
        // ATTRIBUTE_SEARCH_INVALID(40036)，与 POST 条件树路径同语义
        assertEquals(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID.problemCode, ex.code)
    }

    // ================================ 5. round-2 加宽算子（静态白名单对齐条件树矩阵） ================================

    @Test
    fun `username in widened op matches tree matrix`() {
        // username 族 text =in=（round-2 加宽）：原始串 in
        assertEquals(setOf("alice", "bob"), usernamesFor("username=in=(alice,bob)"))
    }

    @Test
    fun `role uuid neq is not exists`() {
        // alice/carol 持 it_role → NOT EXISTS 排除二者，其余 5 人命中
        assertEquals(
            setOf("bob", "dave", "eve", "frank", "heidi"),
            usernamesFor("role_uuid!=$roleItUuid")
        )
    }

    @Test
    fun `role uuid eq against resolved but unassigned role is always false`() {
        // empty_role 存在（可解析）但零分配：EXISTS 恒假 → 空集
        assertEquals(emptySet<String>(), usernamesFor("role_uuid==$roleEmptyUuid"))
    }

    @Test
    fun `role uuid out against resolved but unassigned role is always true`() {
        // 空解析集恒真的近亲路径：角色可解析但无人持有 → NOT EXISTS 恒真 → 全部 7 人
        assertEquals(
            setOf("alice", "bob", "carol", "dave", "eve", "frank", "heidi"),
            usernamesFor("role_uuid!=$roleEmptyUuid")
        )
    }

    // ================================ 6. 等保 P2：email/phone 密文 + 盲索引 ================================

    /** 经仓储真实写路径落一个带手机号/邮箱的成员（密文化 + 盲索引由仓储边界完成）。 */
    private fun seedCryptoUser(username: String, phone: String?, email: String?): net.uiam.core.domain.entity.MembershipEntity {
        val entity = net.uiam.core.domain.entity.MembershipEntity(
            tenantId = tenantId,
            spaceId = spaceId,
            username = username,
            email = email,
            phone = phone,
            status = 1,
        )
        membershipRepository.insertMembership(entity)
        return entity
    }

    /** crypto 用例各自清场：JUnit 默认方法顺序不保证本段最后跑，计数敏感用例不能看到 crypto-user-* 行。 */
    @AfterEach
    fun cleanupCryptoUsers() {
        exec("DELETE FROM identity_memberships WHERE tenant_id = ? AND username LIKE 'crypto-user-%'", tenantId)
    }

    @Test
    fun `phone filter matches seeded member through blind index with normalization`() {
        seedCryptoUser("crypto-user-a", phone = "13800000000", email = "Crypto.User@X.COM")
        // E.164 别名（+86 前缀形态）与邮箱大小写归一后同盲索引：双方言同一命中
        assertEquals(setOf("crypto-user-a"), usernamesFor("phone==+8613800000000"))
        assertEquals(setOf("crypto-user-a"), usernamesFor("email==crypto.USER@x.com"))
        // 别的号码不命中（盲索引查得到/查不到）
        assertEquals(emptySet<String>(), usernamesFor("phone==13900000000"))
    }

    @Test
    fun `phone wildcard contains is rejected with 400`() {
        val ex = assertThrows<ProblemException> { usernamesFor("phone==*123*") }
        assertEquals(net.uiam.core.domain.enums.ErrorCodeEnum.INVALID_PARAMETER.problemCode, ex.code)
    }

    @Test
    fun `duplicate phone violates unique index on blind index column`() {
        seedCryptoUser("crypto-user-b1", phone = "13700000000", email = null)
        // uk_membership_tenant_phone 已绑 phone_idx：同手机号（归一后同盲索引）二次插入 → DB 唯一键拒绝
        // （username 各异，排除 uk_membership_tenant_username 先行拦截的假阳性）
        assertThrows<org.jooq.exception.IntegrityConstraintViolationException> {
            seedCryptoUser("crypto-user-b2", phone = "+86 137-0000-0000", email = null)
        }
    }

    @Test
    fun `stored phone ciphertext is not plaintext and read decrypts`() {
        val entity = seedCryptoUser("crypto-user-c", phone = "13600000000", email = null)
        // 库里落的是 v1: 密文，不出现明文
        val raw = conn.createStatement().use { st ->
            st.executeQuery("SELECT phone FROM identity_memberships WHERE id = ${entity.id}").use { rs ->
                rs.next(); rs.getString(1)
            }
        }
        org.junit.jupiter.api.Assertions.assertTrue(raw.startsWith("v1:"), "库值应为密文，实际=$raw")
        org.junit.jupiter.api.Assertions.assertFalse(raw.contains("13600000000"))
        // 仓储读回 = 明文（写路径 normalizePhone→encrypt，读回即 canonical E.164，与盲索引同口径）
        val loaded = membershipRepository.findMembershipById(entity.id!!)
        org.junit.jupiter.api.Assertions.assertEquals("+8613600000000", loaded!!.phone)
    }
}
