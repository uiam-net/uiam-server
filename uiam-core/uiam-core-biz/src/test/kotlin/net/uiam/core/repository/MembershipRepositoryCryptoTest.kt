package net.uiam.core.repository

import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.core.crypto.TestUiamCryptoKeys
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.db.tables.IdentityMemberships
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * [MembershipRepository] 加解密边界测试（等保 P2，MockConnection 驱动真实 jOOQ 渲染/绑定路径）。
 *
 * 断言三件事：
 * 1. **写前密文化 + 盲索引**：insert/update 对 email/phone 绑 `v1:` 密文（随机 IV，同值两次不同）
 *    与 64 位小写 hex 盲索引（同归一形恒等）；
 * 2. **等值查询走 *_idx 列**：findMembershipByTenantAndPhone 渲染 `phone_idx = ?`（HMAC 绑定值），
 *    密文列（phone）上无 WHERE；归一后空白的入参不发 SQL 直接不命中；
 * 3. **读后解密**：库值（v1: 密文）映射为明文 entity。
 *
 * **DB coverage gap:** 唯一键 409（uk_membership_tenant_phone 绑 idx 列）是 DB 级行为，
 * 由 MembershipFilterRealDbIT（UIAM_IT_JDBC_URL 门控）在真实双方言上兜底。
 */
class MembershipRepositoryCryptoTest {

    private val crypto = TestUiamCryptoKeys.service()
    private val table = IdentityMemberships.IDENTITY_MEMBERSHIPS

    /** 捕获最后执行的 SQL 与绑定；cannedRow 非空时对 select 返回该单行。 */
    private class Capture : org.jooq.tools.jdbc.MockDataProvider {
        var lastSql: String = ""
        var lastBinds: List<Any?> = emptyList()
        var cannedRow: org.jooq.Result<org.jooq.Record>? = null

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            cannedRow?.let {
                return arrayOf(MockResult(1, it))
            }
            return if (lastSql.trimStart().startsWith("select")) {
                // 查询：返回字段齐备的空结果集（jOOQ 需要字段元数据做映射）
                arrayOf(MockResult(0, DSL.using(SQLDialect.MYSQL).newResult(*IdentityMemberships.IDENTITY_MEMBERSHIPS.fields())))
            } else {
                arrayOf(MockResult(1, null))
            }
        }
    }

    private fun repo(capture: Capture): MembershipRepository =
        MembershipRepository(
            DSL.using(org.jooq.tools.jdbc.MockConnection(capture), SQLDialect.MYSQL),
            SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z")),
            crypto,
        )

    private fun entity(phone: String?, email: String? = "alice@x.com") = MembershipEntity(
        id = 1L,
        uuid = "m-1",
        tenantId = 9L,
        spaceId = 77L,
        username = "alice",
        email = email,
        phone = phone,
        status = 1,
    )

    // ================================ 写侧 ================================

    @Test
    fun `insert binds ciphertext and blind index for phone and email`() {
        val capture = Capture()
        repo(capture).insertMembership(entity(phone = "13800000000"))

        val binds = capture.lastBinds
        // 列序：id, uuid, tenant_id, space_id, username, email, email_idx, phone, phone_idx, ...
        val emailBind = binds[5] as String
        val emailIdxBind = binds[6] as String
        val phoneBind = binds[7] as String
        val phoneIdxBind = binds[8] as String

        assertTrue(emailBind.startsWith("v1:"), "email 应落密文 v1:，实际=$emailBind")
        assertTrue(phoneBind.startsWith("v1:"), "phone 应落密文 v1:，实际=$phoneBind")
        assertTrue(!binds.contains("13800000000"), "明文手机号不得出现在任何绑定里 binds=$binds")
        assertTrue(!binds.contains("alice@x.com"), "明文邮箱不得出现在任何绑定里 binds=$binds")

        // 盲索引：64 位小写 hex、归一后入函数
        assertEquals(crypto.phoneIndex("13800000000"), phoneIdxBind)
        assertEquals(64, phoneIdxBind.length)
        assertTrue(phoneIdxBind.all { it in '0'..'9' || it in 'a'..'f' })
        assertEquals(crypto.emailIndex("alice@x.com"), emailIdxBind)
    }

    @Test
    fun `same phone twice encrypts differently but indexes identically`() {
        val first = Capture()
        repo(first).insertMembership(entity(phone = "13800000000"))
        val second = Capture()
        repo(second).insertMembership(entity(phone = "13800000000"))

        // 随机 IV：密文不可等值比较
        assertTrue(first.lastBinds[7] != second.lastBinds[7], "同明文两次加密产物应不同（随机 IV）")
        // 确定性 HMAC：盲索引可等值
        assertEquals(first.lastBinds[8], second.lastBinds[8])
    }

    @Test
    fun `update normalizes then encrypts so aliases share one index`() {
        val capture = Capture()
        repo(capture).updateMembership(entity(phone = "+86 138-0000-0000"))
        // update 绑定序：uuid(0), tenant_id(1), space_id(2), username(3), email(4), email_idx(5), phone(6), phone_idx(7)
        // 归一（去空白/补国家码）先于 HMAC：与裸号同索引
        assertEquals(crypto.phoneIndex("13800000000"), capture.lastBinds[7])
    }

    @Test
    fun `update with null phone binds null for column and index`() {
        // clearUserPhone 语义：phone = null → 密文列与 idx 列双清
        val capture = Capture()
        repo(capture).updateMembership(entity(phone = null, email = null))
        assertNull(capture.lastBinds[4])
        assertNull(capture.lastBinds[5])
        assertNull(capture.lastBinds[6])
        assertNull(capture.lastBinds[7])
    }

    // ================================ 读侧 / 等值查询 ================================

    @Test
    fun `findByTenantAndPhone filters on blind index column with hmac bind`() {
        val capture = Capture()
        val hit = repo(capture).findMembershipByTenantAndPhone(9L, "+8613800000000")

        assertNull(hit) // 罐头空结果
        assertTrue(capture.lastSql.contains("phone_idx = ?"), capture.lastSql)
        assertTrue(!capture.lastSql.contains("phone = ?"), "密文列禁止 WHERE：${capture.lastSql}")
        // 归一后入函数：三种写法同一绑定值
        assertEquals(crypto.phoneIndex("13800000000"), capture.lastBinds[1])
    }

    @Test
    fun `findByTenantAndPhone with unnormalizable value short circuits null`() {
        val capture = Capture()
        val hit = repo(capture).findMembershipByTenantAndPhone(9L, "abc")
        assertNull(hit)
        // 未发 SQL（无等值条件可构造）
        assertEquals("", capture.lastSql)
    }

    @Test
    fun `findByTenantAndEmail filters on email_idx`() {
        val capture = Capture()
        repo(capture).findMembershipByTenantAndEmail(9L, "Alice@X.com")
        assertTrue(capture.lastSql.contains("email_idx = ?"), capture.lastSql)
        assertTrue(!capture.lastSql.contains("email = ?"), "密文列禁止 WHERE：${capture.lastSql}")
        assertEquals(crypto.emailIndex("alice@x.com"), capture.lastBinds[1])
    }

    @Test
    fun `read path decrypts stored ciphertext into plaintext entity`() {
        val dsl = DSL.using(SQLDialect.MYSQL)
        val result = dsl.newResult(*table.fields())
        val record = dsl.newRecord(*table.fields())
        result.add(record)
        record.set(table.ID, 1L)
        record.set(table.UUID, "m-1")
        record.set(table.TENANT_ID, 9L)
        record.set(table.SPACE_ID, 77L)
        record.set(table.USERNAME, "alice")
        record.set(table.EMAIL, crypto.encrypt("alice@x.com"))
        record.set(table.EMAIL_IDX, crypto.emailIndex("alice@x.com"))
        record.set(table.PHONE, crypto.encrypt("13800000000"))
        record.set(table.PHONE_IDX, crypto.phoneIndex("13800000000"))
        record.set(table.STATUS, 1)

        val capture = Capture().apply { cannedRow = result }
        val loaded = repo(capture).findMembershipById(1L)

        // entity 全程明文（读后解密）
        assertEquals("alice@x.com", loaded!!.email)
        assertEquals("13800000000", loaded.phone)
    }

    @Test
    fun `listByPhone cross tenant uses blind index`() {
        val capture = Capture()
        repo(capture).listMembershipsByPhone("13800000000")
        assertTrue(capture.lastSql.contains("phone_idx = ?"), capture.lastSql)
    }
}
