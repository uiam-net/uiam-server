package net.uiam.core.search

import org.jooq.Condition
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.service.authz.IRoleUuidResolver
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import net.uiam.metadata.attribute.repository.AttributeRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 动态 RSQL specs 装配测试（GET /admv1/users 与 /admv1/spaces/{spaceId}/users 的条件树等价能力）。
 *
 * 断言以 jOOQ 按各自方言真实渲染（renderInlined）的 SQL 子串（小写）为准：
 * PG 形态 = `->>` / `@>` / `ilike` / `cast numeric` / `jsonb_exists`；
 * MySQL 形态 = `json_unquote(json_extract)` / `json_contains` / `cast decimal` / `json_contains_path`。
 * 语义对照 MembershipFilterCompiler + JsonPredicates（语法规格 v1 表）；不连库。
 *
 * **DB coverage gap:** 仅渲染层验证，方言语义未在真实 MySQL/PostgreSQL 上执行。
 *
 * @author UIAM Team
 * @since 2026-10-04
 */
class MembershipAttributeRsqlSpecsTest {

    private val tenantId = 9L
    private val spaceId = 77L

    // ================================ Fixtures ================================

    /** 36 字符属性 uuid（selector 语义 = 属性 uuid）。 */
    private fun uuidOf(n: Long): String = "0197bc2e-7def-7000-8000-%012d".format(n)

    private fun field(id: Long, valueType: String, filterable: Boolean = true) = AttributeEntity(
        id = id,
        uuid = uuidOf(id),
        tenantId = tenantId,
        spaceId = spaceId,
        fieldKey = "k_$id",
        displayName = "字段$id",
        category = "custom",
        valueType = valueType,
        filterable = filterable,
    )

    private val numberField = field(101L, "number")
    private val multiField = field(102L, "multiselect")
    private val textField = field(103L, "text")
    private val dateField = field(104L, "date")
    private val selectField = field(105L, "select")
    private val notFilterableField = field(106L, "text", filterable = false)

    private val allFields = listOf(numberField, multiField, textField, dateField, selectField, notFilterableField)

    private fun option(fieldId: Long, uuid: String, value: String) = AttributeOptionEntity(
        id = fieldId * 10 + uuid.length,
        uuid = uuid,
        tenantId = tenantId,
        spaceId = spaceId,
        fieldId = fieldId,
        optionValue = value,
    )

    private val options = mapOf(
        102L to listOf(option(102L, "opt-1", "blue"), option(102L, "opt-quote", "包含\"引号\\反斜杠")),
        105L to listOf(option(105L, "opt-vip", "VIP")),
    )

    /** role_uuid 解析桩：role-gone 不存在（未知角色）。 */
    private class StubResolver : IRoleUuidResolver {
        private val ids = mapOf("role-a" to 9001L, "role-b" to 9002L)
        override fun findRoleIdByUuid(tenantId: Long, roleUuid: String): Long? = ids[roleUuid]
        override fun findRoleUuidsByRoleIds(tenantId: Long, roleIds: Collection<Long>): Map<Long, String> = emptyMap()
    }

    private fun repo(fields: List<AttributeEntity> = allFields): AttributeRepository =
        mock(AttributeRepository::class.java).apply {
            `when`(listBySpace(tenantId, spaceId)).thenReturn(fields)
            // any() 匹配器返回 null，直接传给非空 Kotlin 参数会触发 NPE（repo 惯例：哑实例兜底，匹配器已在调用时注册）
            `when`(listOptionsByFieldIds(any<Collection<Long>>() ?: emptyList())).thenAnswer { inv ->
                val ids = inv.getArgument<Collection<Long>>(0)
                options.filterKeys { it in ids }
            }
        }

    private val defaultRepo = repo()
    private val defaultResolver = StubResolver()

    private fun specs(filter: String, dialect: SQLDialect, repo: AttributeRepository = defaultRepo, spaceId: Long? = this.spaceId) =
        MembershipAttributeRsqlSpecs(DSL.using(dialect), repo, defaultResolver).specsFor(tenantId, spaceId, filter)

    private fun parse(filter: String, dialect: SQLDialect, repo: AttributeRepository = defaultRepo, spaceId: Long? = this.spaceId): Condition? =
        MembershipRsqlFilterAdapter.parse(filter, specs(filter, dialect, repo, spaceId))

    private fun parsePg(filter: String, repo: AttributeRepository = defaultRepo, spaceId: Long? = this.spaceId) =
        DSL.using(SQLDialect.POSTGRES).renderInlined(parse(filter, SQLDialect.POSTGRES, repo, spaceId)!!)
            .lowercase()

    private fun parseMy(filter: String, repo: AttributeRepository = defaultRepo, spaceId: Long? = this.spaceId) =
        DSL.using(SQLDialect.MYSQL).renderInlined(parse(filter, SQLDialect.MYSQL, repo, spaceId)!!)
            .lowercase().replace("`", "")

    private fun assertErrorCode(errorCode: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val exception = assertThrows<ProblemException>(block)
        assertEquals(errorCode.problemCode, exception.code)
        return exception
    }

    // ================================ 语法规格 v1：五类属性 ================================

    @Test
    fun `select attribute eq translates option uuid and renders per dialect`() {
        val pg = parsePg("${selectField.uuid}==opt-vip")
        assertTrue(pg.contains("extensions->>'f_105'"), pg)
        assertTrue(pg.contains("'vip'"), pg)
        val my = parseMy("${selectField.uuid}==opt-vip")
        assertTrue(my.contains("json_unquote(json_extract(extensions,'\$.f_105'))"), my)
        assertTrue(my.contains("'vip'"), my)
    }

    @Test
    fun `select attribute unknown option rejected`() {
        val ex = assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            parsePg("${selectField.uuid}==opt-gone")
        }
        assertTrue(ex.message!!.contains("选项不存在"), ex.message)
    }

    @Test
    fun `multiselect in renders contains-any per dialect`() {
        val pg = parsePg("${multiField.uuid}=in=(opt-1,opt-quote)")
        assertTrue(pg.contains("@>"), pg)
        assertTrue(pg.contains("blue"), pg)
        assertTrue(pg.contains(" or "), pg)
        // 选项值 JSON 字符串转义（防拼出非法 JSON 绑定文档）
        assertTrue(pg.contains("\\\"引号\\\\反斜杠"), pg)
        val my = parseMy("${multiField.uuid}=in=(opt-1,opt-quote)")
        assertTrue(my.contains("json_contains"), my)
        assertTrue(my.contains(" or "), my)
    }

    @Test
    fun `contains all equivalent as repeated in ands`() {
        val pg = parsePg("${multiField.uuid}=in=(opt-1);${multiField.uuid}=in=(opt-quote)")
        assertTrue(pg.contains(" and "), pg)
        assertTrue(pg.contains("@>"), pg)
        val my = parseMy("${multiField.uuid}=in=(opt-1);${multiField.uuid}=in=(opt-quote)")
        assertTrue(my.contains(" and "), my)
        assertTrue(my.contains("json_contains"), my)
    }

    @Test
    fun `out renders not-contains-each for multiselect`() {
        val pg = parsePg("${multiField.uuid}=out=(opt-1,opt-quote)")
        assertTrue(pg.contains("not"), pg)
        assertTrue(pg.contains("@>"), pg)
        assertTrue(pg.contains(" and "), pg)
        val my = parseMy("${multiField.uuid}=out=(opt-1,opt-quote)")
        assertTrue(my.contains("not"), my)
        assertTrue(my.contains("json_contains"), my)
        assertTrue(my.contains(" and "), my)
    }

    @Test
    fun `null literal renders json empty semantics per dialect`() {
        // 字面量集 2026-10-04 修正：('null', '', '[]') + 提取 IS NULL 兜底（见 JsonPredicates.isEmpty KDoc）；
        // 旧集 ('null','\"\"','[]') 的 '\"\"' 为死分支、''（JSON 空串）漏计，已按 spec-v1 收敛
        val pg = parsePg("${multiField.uuid}==null")
        assertTrue(pg.contains("in ('null', '', '[]')"), pg)
        assertTrue(pg.contains("extensions->>'f_102' is null"), pg)
        assertTrue(pg.contains("not jsonb_exists"), pg)
        val my = parseMy("${multiField.uuid}==null")
        assertTrue(my.contains("not json_contains_path"), my)
        // !=null = 整体取反
        val pgNeg = parsePg("${multiField.uuid}!=null")
        assertTrue(pgNeg.contains("not ("), pgNeg)
    }
    @Test
    fun `quoted null string is indistinguishable from null literal`() {
        // rsql-parser 2.1.0 不保留引号性：sel=="null" 与 sel==null 同为空语义（OpenAPI 已注明）；
        // 匹配字面字符串用 sel==*null* contains。
        val quoted = parsePg("${textField.uuid}==\"null\"")
        val bare = parsePg("${textField.uuid}==null")
        assertEquals(bare, quoted)
        val literal = parsePg("${textField.uuid}==*null*")
        assertTrue(literal.contains("ilike"), literal)
    }

    @Test
    fun `text attribute wildcard eq renders case-insensitive contains`() {
        val pg = parsePg("${textField.uuid}==*张*")
        assertTrue(pg.contains("ilike"), pg)
        assertTrue(pg.contains("张"), pg)
        assertTrue(pg.contains("escape '!'"), pg)
        val my = parseMy("${textField.uuid}==*张*")
        assertTrue(my.contains("like"), my)
        assertFalse(my.contains("ilike"), my)
    }

    @Test
    fun `number attribute gt renders numeric compare per dialect`() {
        val pg = parsePg("${numberField.uuid}=gt=5")
        assertTrue(pg.contains("cast(extensions->>'f_101' as numeric) >"), pg)
        val my = parseMy("${numberField.uuid}=gt=5")
        assertTrue(my.contains("cast(json_extract(extensions,'\$.f_101') as decimal(65,10)) >"), my)
    }

    @Test
    fun `date attribute validates iso date and compares lexicographically`() {
        val pg = parsePg("${dateField.uuid}=ge=2026-01-02")
        assertTrue(pg.contains("extensions->>'f_104' >="), pg)
        val my = parseMy("${dateField.uuid}=ge=2026-01-02")
        assertTrue(my.contains("json_unquote(json_extract(extensions,'\$.f_104')) >="), my)
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            parsePg("${dateField.uuid}=ge=not-a-date")
        }
    }

    // ================================ role_uuid 伪字段 ================================

    @Test
    fun `role uuid in resolves to exists subquery`() {
        val pg = parsePg("role_uuid=in=(role-a,role-b)")
        assertTrue(pg.contains("exists"), pg)
        assertTrue(pg.contains("authz_subject_roles"), pg)
        assertTrue(pg.contains("9001"), pg)
        assertTrue(pg.contains("9002"), pg)
        val my = parseMy("role_uuid=in=(role-a,role-b)")
        assertTrue(my.contains("exists"), my)
        assertTrue(my.contains("authz_subject_roles"), my)
        assertTrue(my.contains("9001"), my)
    }

    @Test
    fun `or filter mixing static and attribute selectors compiles with attribute specs attached`() {
        // 跨字段 OR 无法经 legacy 平面 visitor 收集 selector（OrNode 被拒）→ 保守装配：
        // 属性 specs 必须仍在白名单，合法 OR filter 不得误报 Unknown filter selector
        val r = repo()
        val pg = parsePg("status==1,${selectField.uuid}==opt-vip", repo = r)
        assertTrue(pg.contains(" or "), pg)
        assertTrue(pg.contains("status"), pg)
        assertTrue(pg.contains("extensions->>'f_105'"), pg)
        assertTrue(pg.contains("'vip'"), pg)
        // 保守降级恰付一次批量属性元数据查询
        verify(r, times(1)).listBySpace(tenantId, spaceId)
        // 两个属性 selector 的 OR 同理
        val pg2 = parsePg("${textField.uuid}==a,${numberField.uuid}=gt=3", repo = r)
        assertTrue(pg2.contains(" or "), pg2)
        assertTrue(pg2.contains("->>'f_103'"), pg2)
        assertTrue(pg2.contains("f_101"), pg2)
    }

    @Test
    fun `unknown role uuid rejected`() {
        val ex = assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            parsePg("role_uuid==role-gone")
        }
        assertTrue(ex.message!!.contains("未知的角色"), ex.message)
    }

    @Test
    fun `role uuid neq and out negate to not exists`() {
        // round-2 对齐条件树矩阵：role_uuid 否定 = 成员**全无**这些角色 = NOT EXISTS
        for (filter in listOf("role_uuid!=role-a", "role_uuid=out=(role-a,role-b)")) {
            val pg = parsePg(filter)
            assertTrue(pg.contains("not exists"), pg)
            assertTrue(pg.contains("authz_subject_roles"), pg)
            assertTrue(pg.contains("9001"), pg)
            val my = parseMy(filter)
            assertTrue(my.contains("not exists"), my)
            assertTrue(my.contains("authz_subject_roles"), my)
        }
    }

    @Test
    fun `role condition zero ids polarity both edges`() {
        // 空解析集极性（防御分支；当前 resolver 契约 null→400 使其运行期不可达，
        // 为未来批量/可空解析形态锁定语义）：正相（eq/in）= 恒假；否定（neq/out）= 恒真
        // （「全无这些角色」对空集 vacuously true）
        val pg = DSL.using(SQLDialect.POSTGRES)
        val specs = MembershipAttributeRsqlSpecs(pg, defaultRepo, defaultResolver)
        val positive = pg.renderInlined(specs.roleCondition(emptyList(), negate = false)).lowercase()
        assertTrue(positive.contains("false"), positive)
        val negative = pg.renderInlined(specs.roleCondition(emptyList(), negate = true)).lowercase()
        assertTrue(negative.contains("true"), negative)
        assertFalse(negative.contains("not exists"), negative)
        val notExists = pg.renderInlined(specs.roleCondition(listOf(9001L), negate = true)).lowercase()
        assertTrue(notExists.contains("not exists"), notExists)
    }

    // ================================ selector 白名单 ================================

    @Test
    fun `unknown non filterable and cross space attribute selectors are rejected`() {
        // 未知 uuid（不在空间 filterable 属性集）
        val ex = assertThrows<ProblemException> { parsePg(uuidOf(999L) + "==x") }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, ex.code)
        assertEquals("Unknown filter selector: ${uuidOf(999L)}", ex.message)

        // 非 filterable 属性：不进白名单，同 unknown selector
        val ex2 = assertThrows<ProblemException> { parsePg("${notFilterableField.uuid}==x") }
        assertEquals("Unknown filter selector: ${notFilterableField.uuid}", ex2.message)

        // 跨空间属性：listBySpace 只返回本空间活行 → 不在白名单
        val otherSpaceRepo = repo(fields = allFields)
        val ex3 = assertThrows<ProblemException> { parsePg("${uuidOf(888L)}==x", repo = otherSpaceRepo) }
        assertEquals("Unknown filter selector: ${uuidOf(888L)}", ex3.message)
    }

    @Test
    fun `tenant endpoint without space context rejects attribute selectors`() {
        val ex = assertThrows<ProblemException> {
            parsePg("${selectField.uuid}==opt-vip", spaceId = null)
        }
        assertEquals("Unknown filter selector: ${selectField.uuid}", ex.message)
        verifyNoInteractions(defaultRepo)
    }

    @Test
    fun `role uuid works without space context`() {
        val condition = parse("role_uuid==role-a", SQLDialect.POSTGRES, spaceId = null)
        assertNotNull(condition)
        val sql = DSL.using(SQLDialect.POSTGRES).renderInlined(condition!!).lowercase()
        assertTrue(sql.contains("authz_subject_roles"), sql)
    }

    @Test
    fun `multiselect rejects non null eq with guidance`() {
        val ex = assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            parsePg("${multiField.uuid}==opt-1")
        }
        assertTrue(ex.message!!.contains("=in="), ex.message)
    }

    @Test
    fun `select and multiselect reject range operators at whitelist`() {
        val ex = assertThrows<ProblemException> { parsePg("${selectField.uuid}=gt=2026-01-01") }
        assertTrue(ex.message!!.contains("supports == != =in= =out= only"), ex.message)
        assertThrows<ProblemException> { parsePg("${multiField.uuid}=le=3") }
    }

    // ================================ 装配纪律（N+1） ================================

    @Test
    fun `static only filter triggers no attribute metadata query`() {
        val r = repo()
        val condition = parse("status==1;username==*amy*", SQLDialect.POSTGRES, repo = r)
        assertNotNull(condition)
        verifyNoInteractions(r)
    }

    @Test
    fun `attribute selector triggers exactly one batched metadata query`() {
        val r = repo()
        parse("${textField.uuid}==x", SQLDialect.POSTGRES, repo = r)
        verify(r, times(1)).listBySpace(tenantId, spaceId)
    }

    @Test
    fun `option translation is lazy and memoized`() {
        val r = repo()
        // 纯 text 属性 filter 不查选项
        parse("${textField.uuid}==x", SQLDialect.POSTGRES, repo = r)
        verify(r, never()).listOptionsByFieldIds(any() ?: emptyList<Long>())
        // 选项型属性 filter 首次命中批量查一次
        parse("${multiField.uuid}=in=(opt-1,opt-quote)", SQLDialect.POSTGRES, repo = r)
        verify(r, times(1)).listOptionsByFieldIds(any() ?: emptyList<Long>())
        // 同一请求内两次命中（contains_all 展开）仍只查一次
        parse("${multiField.uuid}=in=(opt-1);${multiField.uuid}=in=(opt-quote)", SQLDialect.POSTGRES, repo = r)
        verify(r, times(2)).listOptionsByFieldIds(any() ?: emptyList<Long>())
    }

    // ================================ 混合 filter ================================

    @Test
    fun `static role and attribute selectors compose`() {
        val pg = parsePg("status==1;role_uuid==role-a;${selectField.uuid}==opt-vip")
        assertTrue(pg.contains("status"), pg)
        assertTrue(pg.contains("authz_subject_roles"), pg)
        assertTrue(pg.contains("'vip'"), pg)
        assertTrue(pg.contains(" and "), pg)
    }
}
