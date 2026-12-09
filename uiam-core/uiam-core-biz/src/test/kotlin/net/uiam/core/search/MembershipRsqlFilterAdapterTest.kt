package net.uiam.core.search

import org.jooq.Condition
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.SortField
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import net.uiam.core.crypto.TestUiamCryptoKeys
import net.uiam.core.crypto.UiamCryptoHolder
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters

/**
 * /admv1/users 的 RSQL 适配器测试（统一查询标准）。
 *
 * 等保 P2（2026-10-17）：email/phone selector 走盲索引（归一后 HMAC 绑 *_idx 列），
 * `*v*` contains 对两 selector 拒绝；q 关键字不再命中 email/phone。
 */
class MembershipRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @BeforeEach
    fun setUpHolder() {
        UiamCryptoHolder.set(TestUiamCryptoKeys.service())
    }

    @AfterEach
    fun tearDownHolder() {
        UiamCryptoHolder.clear()
    }

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(MembershipRsqlFilterAdapter.parse(null))
        assertNull(MembershipRsqlFilterAdapter.parse("  "))
        assertNull(MembershipRsqlFilterAdapter.keyword(null))
        assertNull(MembershipRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `status and member type compile to typed predicates`() {
        val sql = render(MembershipRsqlFilterAdapter.parse("status==1;member_type=in=(internal,external)")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("member_type"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `text selectors support contains`() {
        val sql = render(MembershipRsqlFilterAdapter.parse("username==*张*")!!)
        assertTrue(sql.contains("username"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `created_at supports iso range`() {
        val sql = render(MembershipRsqlFilterAdapter.parse("created_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        val ex = assertThrows<ProblemException> { MembershipRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { MembershipRsqlFilterAdapter.parse("space_id==1") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { MembershipRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { MembershipRsqlFilterAdapter.parse("status==abc") }.message
        )
        checkNotNull(MembershipRsqlFilterAdapter.parse("status==1,member_type==external")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over identity text fields`() {
        val sql = render(MembershipRsqlFilterAdapter.keyword("alice")!!)
        assertTrue(sql.contains("or"), sql)
        assertTrue(sql.contains("username"), sql)
        assertTrue(sql.contains("display_name"), sql)
        // 等保 P2：email/phone 已密文化，退出 q 命中面（模糊不可表达）
        assertFalse(sql.contains("email"), sql)
        assertFalse(sql.contains("phone"), sql)
    }

    @Test
    fun `email and phone selectors compile to blind index equality`() {
        // 密文列（email/phone）不得出现在 WHERE；等值面整体翻转到 *_idx 盲索引列
        val emailSql = renderBinds(MembershipRsqlFilterAdapter.parse("email==Alice@X.com")!!)
        assertTrue(emailSql.contains("email_idx = ?"), emailSql)
        assertFalse(emailSql.contains("email = ?"), emailSql)

        val phoneSql = renderBinds(MembershipRsqlFilterAdapter.parse("phone==13800000000")!!)
        assertTrue(phoneSql.contains("phone_idx = ?"), phoneSql)
        assertFalse(phoneSql.contains("phone = ?"), phoneSql)
    }

    @Test
    fun `email and phone normalize before hashing`() {
        // 同一人两种写法（E.164 补国家码 / 大小写）→ 同一盲索引绑定值
        val bare = bindOf(MembershipRsqlFilterAdapter.parse("phone==13800000000")!!)
        val e164 = bindOf(MembershipRsqlFilterAdapter.parse("phone==+8613800000000")!!)
        assertEquals(bare, e164)

        val lower = bindOf(MembershipRsqlFilterAdapter.parse("email==alice@x.com")!!)
        val mixed = bindOf(MembershipRsqlFilterAdapter.parse("email==Alice@X.com")!!)
        assertEquals(lower, mixed)
    }

    @Test
    fun `email and phone in and out compile against blind index`() {
        val inSql = renderBinds(MembershipRsqlFilterAdapter.parse("phone=in=(13800000000,13900000000)")!!)
        assertTrue(inSql.contains("phone_idx in (?, ?)"), inSql)
        val outSql = renderBinds(MembershipRsqlFilterAdapter.parse("email=out=(a@x.com,b@x.com)")!!)
        assertTrue(outSql.contains("email_idx not in (?, ?)"), outSql)
        val neqSql = renderBinds(MembershipRsqlFilterAdapter.parse("phone!=13800000000")!!)
        assertTrue(neqSql.contains("phone_idx <> ?"), neqSql)
    }

    @Test
    fun `email and phone wildcard contains is rejected`() {
        // 等保 P2 检索退化：模糊命中面移除，显式 400 而非静默零命中
        val ex = assertThrows<ProblemException> { MembershipRsqlFilterAdapter.parse("phone==*123*") }
        assertTrue(ex.message!!.contains("精确等值"), ex.message)
        assertThrows<ProblemException> { MembershipRsqlFilterAdapter.parse("email==*x*") }
    }

    @Test
    fun `email and phone blank values are rejected`() {
        assertThrows<ProblemException> { MembershipRsqlFilterAdapter.parse("phone==") }
        assertThrows<ProblemException> { MembershipRsqlFilterAdapter.parse("email=in=(a@x.com,)") }
    }

    /** 保留绑定占位符的渲染（小写、剥方言标识符引用），断言谓词落在盲索引列上用。 */
    private fun renderBinds(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).render(condition).lowercase().replace("\"", "")

    /** 渲染内联后的首个绑定值（盲索引确定性断言用）。 */
    private fun bindOf(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition)
            .substringAfter("'").substringBefore("'")

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = MembershipRsqlFilterAdapter.sort("username,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order`() {
        val fields = MembershipRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("created_at"), sql)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { MembershipRsqlFilterAdapter.sort("password_hash") }
        assertEquals("Unknown sort field: password_hash", ex.message)
    }

    @Test
    fun `legacy params merge into standard filter`() {
        val merged = RsqlFilters.merge(
            null,
            listOf(
                "status==1".takeIf { true },
                memberTypeFragment("external"),
                null
            )
        )
        assertEquals("status==1;member_type==external", merged)
    }

    @Test
    fun `tree ui matrix parity for fixed fields`() {
        // GET 静态白名单与 POST /admv1/users/search 条件树 UI 矩阵的对齐契约（round-2）：
        // - username/display_name（text）：eq/neq/like/in（树 UI 全集）+ =out=（not-in 的 De Morgan 落点，白名单超集）；
        // - email/phone（等保 P2）：盲索引等值族 eq/neq/in/out——*v* contains 不在矩阵（模糊面已移除）；
        // - created_at/updated_at（datetime）：eq/neq + gt/gte/lt/lte（between 发射端展开为 ge+le）；
        // - member_type：eq/neq/in；status：eq/in；
        // - role_uuid（eq/in/neq/out）属动态 specs，在 MembershipAttributeRsqlSpecsTest 覆盖。
        // 本用例即 parity 契约：树 UI 允许的操作在此必须全部编译通过（渲染冒烟）。
        val pg = DSL.using(SQLDialect.POSTGRES)
        fun renderOk(filter: String) {
            val condition = checkNotNull(MembershipRsqlFilterAdapter.parse(filter)) { "$filter 应编译为条件" }
            pg.render(condition)
        }
        for (selector in listOf("username", "display_name")) {
            for (filter in listOf(
                "$selector==x", "$selector!=x", "$selector==*x*", "$selector=in=(a,b)", "$selector=out=(a,b)"
            )) renderOk(filter)
        }
        // email/phone 走盲索引：取值须能归一（phone 归一后为空的值 400），矩阵摆法本身不受影响
        for (filter in listOf(
            "email==alice@x.com", "email!=alice@x.com",
            "email=in=(alice@x.com,bob@x.com)", "email=out=(alice@x.com,bob@x.com)",
            "phone==13800000000", "phone!=13800000000",
            "phone=in=(13800000000,13900000000)", "phone=out=(13800000000,13900000000)"
        )) renderOk(filter)
        for (selector in listOf("created_at", "updated_at")) {
            for (filter in listOf(
                "$selector==2026-01-01T00:00:00", "$selector!=2026-01-01T00:00:00",
                "$selector=gt=2026-01-01T00:00:00", "$selector=ge=2026-01-01T00:00:00",
                "$selector=lt=2026-01-01T00:00:00", "$selector=le=2026-01-01T00:00:00"
            )) renderOk(filter)
        }
        for (filter in listOf(
            "member_type==internal", "member_type!=internal", "member_type=in=(internal,external)",
            "status==1", "status=in=(1,2)"
        )) renderOk(filter)
    }

    private fun memberTypeFragment(value: String?): String? =
        value?.takeIf { it.isNotBlank() }?.let { "member_type==$it" }
}
