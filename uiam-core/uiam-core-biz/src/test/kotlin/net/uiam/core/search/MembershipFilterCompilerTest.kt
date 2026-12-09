package net.uiam.core.search

import org.jooq.Condition
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.query.UserSearchCondition
import net.uiam.core.domain.query.UserSearchGroup
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * MembershipFilterCompiler 单测（纯渲染层,不连库）。
 *
 * 断言以 jOOQ 按各自方言真实渲染的 SQL 子串（小写）为准:
 * MySQL 形态 = json_extract / cast decimal / json_contains;PG 形态 = ->> / cast numeric / @>。
 * 安全约束:一切用户值只能以绑定参数（?）出现,绝不允许内联进 SQL 文本。
 *
 * **DB coverage gap:** 仅渲染层验证,方言语义未在真实 MySQL/PostgreSQL 上执行。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class MembershipFilterCompilerTest {

    private val crypto = net.uiam.core.crypto.TestUiamCryptoKeys.service()
    private val mysql = MembershipFilterCompiler(DSL.using(SQLDialect.MYSQL), crypto)
    private val postgres = MembershipFilterCompiler(DSL.using(SQLDialect.POSTGRES), crypto)

    // ================================ Fixtures ================================

    private fun field(id: Long, uuid: String, valueType: String, category: String = "custom") =
        AttributeEntity(
            id = id,
            uuid = uuid,
            tenantId = 9L,
            spaceId = 77L,
            fieldKey = "k_$id",
            displayName = "字段$id",
            category = category,
            valueType = valueType,
            filterable = true,
        )

    private val numberField = field(101L, "uuid-number", "number")
    private val labelField = field(102L, "uuid-label", "multiselect", category = "label")
    private val textField = field(103L, "uuid-text", "text")
    private val dateField = field(104L, "uuid-date", "date")
    private val selectField = field(105L, "uuid-select", "select")

    private val fieldsByUuid = listOf(numberField, labelField, textField, dateField, selectField)
        .associateBy { it.uuid!! }

    private val optionValuesByFieldId = mapOf(
        102L to mapOf(
            "opt-1" to "blue",
            "opt-quote" to "包含\"引号\\反斜杠",
        ),
        105L to mapOf("opt-vip" to "VIP"),
    )

    private val roleIdsByRoleUuid = mapOf(
        "role-a" to listOf(9001L),
        "role-b" to listOf(9002L),
        "role-gone" to emptyList<Long>(),
    )

    private fun leaf(
        field: String? = null,
        fieldUuid: String? = null,
        operator: String,
        value: Any? = null,
    ) = UserSearchCondition(field = field, fieldUuid = fieldUuid, operator = operator, value = value)

    private fun group(logic: String, vararg conditions: UserSearchCondition) =
        UserSearchGroup(logic = logic, conditions = conditions.toList())

    private fun nestedGroup(logic: String, conditions: List<UserSearchCondition>) =
        UserSearchCondition(logic = logic, conditions = conditions)

    private fun compileMy(root: UserSearchGroup) =
        mysql.compile(root, fieldsByUuid, optionValuesByFieldId, roleIdsByRoleUuid)

    private fun compilePg(root: UserSearchGroup) =
        postgres.compile(root, fieldsByUuid, optionValuesByFieldId, roleIdsByRoleUuid)

    /** 小写化并剥离方言标识符引用(MySQL 反引号 / PG 双引号),统一断言形态。 */
    private fun clean(sql: String) = sql.lowercase().replace("`", "").replace("\"", "")

    private fun renderMy(c: Condition) = clean(DSL.using(SQLDialect.MYSQL).render(c))
    private fun renderPg(c: Condition) = clean(DSL.using(SQLDialect.POSTGRES).render(c))

    private fun assertErrorCode(errorCode: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val exception = assertThrows(ProblemException::class.java, block)
        assertEquals(errorCode.problemCode, exception.code)
        return exception
    }

    // ================================ Step 1: 代表树双方言渲染 ================================

    @Test
    fun `representative tree renders mysql json shapes`() {
        val root = group(
            "and",
            leaf(field = "username", operator = "like", value = "zhang"),
            nestedGroup(
                "or",
                listOf(
                    leaf(fieldUuid = numberField.uuid, operator = "between", value = listOf(1, 100)),
                    leaf(fieldUuid = labelField.uuid, operator = "contains_any", value = listOf("opt-1")),
                )
            ),
        )
        val sql = renderMy(compileMy(root))

        // 固定列 like:字面包含(escape '!')
        assertTrue(sql.contains("identity_memberships.username"), sql)
        assertTrue(sql.contains("like"), sql)
        assertTrue(sql.contains("escape '!'"), sql)

        // 自定义 number between:MySQL json_extract + cast decimal
        assertTrue(sql.contains("cast(json_extract(extensions,'\$.f_101') as decimal(65,10)) between ? and ?"), sql)

        // 自定义 multiselect contains_any:MySQL json_contains
        assertTrue(sql.contains("json_contains(extensions, cast(? as json), '\$.f_102')"), sql)

        // 组合形态:and 组合 + or 子组带括号
        assertTrue(sql.contains(" or "), sql)
        assertTrue(sql.contains(" and ("), sql)

        // 安全:用户值绝不内联
        assertFalse(sql.contains("zhang"), sql)
        assertFalse(sql.contains("blue"), sql)
    }

    @Test
    fun `representative tree renders pg json shapes`() {
        val root = group(
            "and",
            leaf(field = "username", operator = "like", value = "zhang"),
            nestedGroup(
                "or",
                listOf(
                    leaf(fieldUuid = numberField.uuid, operator = "between", value = listOf(1, 100)),
                    leaf(fieldUuid = labelField.uuid, operator = "contains_any", value = listOf("opt-1")),
                )
            ),
        )
        val sql = renderPg(compilePg(root))

        // 固定列 like(忽略大小写经 lower)
        assertTrue(sql.contains("identity_memberships.username"), sql)
        assertTrue(sql.contains("escape '!'"), sql)

        // 自定义 number between:PG ->> + cast numeric
        assertTrue(sql.contains("cast(extensions->>'f_101' as numeric) between ? and ?"), sql)

        // 自定义 multiselect contains_any:PG @> jsonb
        assertTrue(sql.contains("extensions @> cast(? as jsonb)"), sql)

        // 组合形态
        assertTrue(sql.contains(" or "), sql)
        assertTrue(sql.contains(" and ("), sql)

        // 安全:用户值绝不内联
        assertFalse(sql.contains("zhang"), sql)
        assertFalse(sql.contains("blue"), sql)
    }

    // ================================ Step 2: 拒绝用例 ================================

    @Test
    fun `rejects unknown fixed field`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "hacker_field", operator = "eq", value = "x")))
        }
    }

    @Test
    fun `rejects depth beyond limit and accepts boundary depth`() {
        fun nested(groups: Int): UserSearchGroup {
            var node: UserSearchCondition = leaf(field = "username", operator = "eq", value = "a")
            repeat(groups) {
                node = nestedGroup("and", listOf(node))
            }
            return group("and", node)
        }
        // 根组(1) + 嵌套 7 层 = 深度 8:通过
        val boundary = renderMy(compileMy(nested(7)))
        assertTrue(boundary.contains("username"), boundary)

        // 根组(1) + 嵌套 8 层 = 深度 9:拒绝
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(nested(8))
        }
    }

    @Test
    fun `rejects node count beyond limit and accepts boundary count`() {
        // 根组 + 99 叶子 = 100 节点:通过
        val boundaryLeaves = (1..99).map { leaf(field = "status", operator = "eq", value = 1) }
        assertTrue(renderMy(compileMy(group("and", *boundaryLeaves.toTypedArray()))).contains("status"))

        // 根组 + 100 叶子 = 101 节点:拒绝
        val overLeaves = (1..100).map { leaf(field = "status", operator = "eq", value = 1) }
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", *overLeaves.toTypedArray()))
        }
    }

    @Test
    fun `rejects empty group and malformed not group`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and"))
        }
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(
                group(
                    "not",
                    leaf(field = "username", operator = "eq", value = "a"),
                    leaf(field = "username", operator = "eq", value = "b"),
                )
            )
        }
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("xor", leaf(field = "username", operator = "eq", value = "a")))
        }
    }

    @Test
    fun `rejects type-operator mismatch on custom fields`() {
        // text 用 contains_all
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = textField.uuid, operator = "contains_all", value = listOf("opt-1"))))
        }
        // 自定义 date 用 between
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = dateField.uuid, operator = "between", value = listOf("2026-01-01", "2026-12-31"))))
        }
        // select 用 like
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = selectField.uuid, operator = "like", value = "v")))
        }
        // number 用 like
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = numberField.uuid, operator = "like", value = "1")))
        }
        // select 用 contains_all(仅 contains_any)
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = selectField.uuid, operator = "contains_all", value = listOf("opt-vip"))))
        }
        // multiselect 用 eq
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = labelField.uuid, operator = "eq", value = "opt-1")))
        }
    }

    @Test
    fun `rejects invalid fixed-field operator usage`() {
        // role_uuid 用 like
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "role_uuid", operator = "like", value = "admin")))
        }
        // username 用 between
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "username", operator = "between", value = listOf("a", "b"))))
        }
        // status 用 like
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "status", operator = "like", value = "1")))
        }
    }

    @Test
    fun `rejects unknown option uuid translation failure`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = labelField.uuid, operator = "contains_any", value = listOf("no-such-option"))))
        }
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = selectField.uuid, operator = "eq", value = "no-such-option")))
        }
    }

    @Test
    fun `rejects missing field entity and ambiguous leaf`() {
        // fieldUuid 不在翻译表
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = "uuid-unknown", operator = "eq", value = "x")))
        }
        // field 与 field_uuid 同时出现
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "username", fieldUuid = textField.uuid, operator = "eq", value = "x")))
        }
        // 两者都缺
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(operator = "eq", value = "x")))
        }
        // 缺 operator
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", UserSearchCondition(field = "username", value = "x")))
        }
    }

    @Test
    fun `rejects empty value list and bad range arity`() {
        // in 空列表
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "username", operator = "in", value = emptyList<String>())))
        }
        // between 只有一个值
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "created_at", operator = "between", value = listOf("2026-01-01"))))
        }
        // between 三个值
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(
                group(
                    "and",
                    leaf(field = "created_at", operator = "between", value = listOf("2026-01-01", "2026-06-01", "2026-12-01"))
                )
            )
        }
        // contains_any 空数组
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = labelField.uuid, operator = "contains_any", value = emptyList<String>())))
        }
    }

    // ================================ Step 3: like 字面转义 ================================

    @Test
    fun `escapeLike escapes percent underscore and bang`() {
        assertEquals("a!%b!_c!!d", MembershipFilterCompiler.escapeLike("a%b_c!d"))
        // 先转义 ! 再转义 %:'!%' → '!!' + '!%'
        assertEquals("!!!%", MembershipFilterCompiler.escapeLike("!%"))
    }

    @Test
    fun `fixed column like inlines escaped pattern under renderInlined`() {
        val condition = compileMy(group("and", leaf(field = "username", operator = "like", value = "100%_x")))
        val sql = clean(DSL.using(SQLDialect.MYSQL).renderInlined(condition))
        // 先转义再包裹:输入 100%_x → 100!%!_x,外层再包通配 %
        assertTrue(sql.contains("'%100!%!_x%'"), sql)
        assertTrue(sql.contains("escape '!'"), sql)
    }

    @Test
    fun `custom text like renders ilike on pg`() {
        val condition = compilePg(group("and", leaf(fieldUuid = textField.uuid, operator = "like", value = "keyword")))
        val sql = renderPg(condition)
        assertTrue(sql.contains("extensions->>'f_103' ilike ? escape '!'"), sql)
        assertFalse(sql.contains("keyword"), sql)
    }

    // ================================ Step 4: contains 值 JSON 转义 ================================

    @Test
    fun `contains with quote and backslash option values renders containment form`() {
        val root = group("and", leaf(fieldUuid = labelField.uuid, operator = "contains_any", value = listOf("opt-quote")))

        val mySql = renderMy(compileMy(root))
        assertTrue(mySql.contains("json_contains(extensions, cast(? as json), '\$.f_102')"), mySql)
        // option_value 绝不内联进 SQL 文本
        assertFalse(mySql.contains("包含"), mySql)

        val pgSql = renderPg(compilePg(root))
        assertTrue(pgSql.contains("extensions @> cast(? as jsonb)"), pgSql)
        assertFalse(pgSql.contains("包含"), pgSql)
    }

    @Test
    fun `escapeJsonValue escapes quotes backslash and control chars`() {
        // 反斜杠与引号必须可见地转义,否则会拼出非法 JSON 绑定文档
        assertEquals("a\\\"b\\\\c", MembershipFilterCompiler.escapeJsonValue("a\"b\\c"))
        assertEquals("line1\\nline2\\ttab", MembershipFilterCompiler.escapeJsonValue("line1\nline2\ttab"))
        assertEquals("cr\\rf\\b\\f", MembershipFilterCompiler.escapeJsonValue("cr\rf" + '\u0008' + '\u000C'))
        assertEquals("\\u0000\\u0001end", MembershipFilterCompiler.escapeJsonValue('\u0000'.toString() + '\u0001' + "end"))
        // 非 ASCII 与普通文本原样
        assertEquals("no-op-中文-😀", MembershipFilterCompiler.escapeJsonValue("no-op-中文-😀"))
    }

    @Test
    fun `contains binds json document with escaped option value`() {
        val root = group("and", leaf(fieldUuid = labelField.uuid, operator = "contains_any", value = listOf("opt-quote")))
        val rawOptionValue = optionValuesByFieldId.getValue(102L).getValue("opt-quote")
        // 期望绑定内容:option_value 中的 " 与 \ 必须已转义(escapeJsonValue 正确性由上方单测锚定);
        // label 是 MULTISELECT 数组存储,PG @> 文档需单元素数组包裹(jsonb 包含要求两侧类型一致)
        val escapedValue = """"${MembershipFilterCompiler.escapeJsonValue(rawOptionValue)}""""
        val escapedDoc = """{"f_102":[$escapedValue]}"""
        assertTrue(escapedValue.contains("\\\"") && escapedValue.contains("\\\\"), escapedValue)

        // MySQL json_contains 的绑定参数只有 JSON 值部分(path 是独立的 '\$.f_102' 字面量);
        // jOOQ 内联字符串在 MySQL 方言还会对反斜杠做一层 SQL 字面量转义(\ → \\)
        val mySqlLiteral = escapedValue.replace("\\", "\\\\")
        val myInlined = DSL.using(SQLDialect.MYSQL).renderInlined(compileMy(root)).lowercase()
        assertTrue(myInlined.contains("""cast('$mySqlLiteral' as json)"""), myInlined)

        // PG @> 的绑定参数是完整文档 {"f_102": ...};PG 内联字符串原样(无反斜杠二次转义)
        val pgInlined = DSL.using(SQLDialect.POSTGRES).renderInlined(compilePg(root)).lowercase()
        assertTrue(pgInlined.contains("""cast('$escapedDoc' as jsonb)"""), pgInlined)
        // 未转义的原始形态不得出现
        assertFalse(pgInlined.contains("""'{"f_102":["$rawOptionValue"]}'"""), pgInlined)
    }

    @Test
    fun `contains all joins with and per value`() {
        val root = group(
            "and",
            leaf(fieldUuid = labelField.uuid, operator = "contains_all", value = listOf("opt-1", "opt-quote")),
        )
        val sql = renderPg(compilePg(root))
        assertTrue(sql.contains(" and "), sql)
        assertFalse(sql.contains(" or "), sql)
        assertTrue(sql.contains("extensions @> cast(? as jsonb)"), sql)
    }

    // ================================ Step 5: role_uuid ================================

    @Test
    fun `role uuid eq renders exists subquery`() {
        val sql = renderMy(compileMy(group("and", leaf(field = "role_uuid", operator = "eq", value = "role-a"))))
        assertTrue(sql.contains("exists"), sql)
        assertTrue(sql.contains("authz_subject_roles"), sql)
        assertTrue(sql.contains("user_id = identity_memberships.id"), sql)
        assertTrue(sql.contains("role_id in (?)"), sql)
    }

    @Test
    fun `role uuid in renders exists with multiple ids`() {
        val sql = renderPg(
            compilePg(group("and", leaf(field = "role_uuid", operator = "in", value = listOf("role-a", "role-b"))))
        )
        assertTrue(sql.contains("exists"), sql)
        assertTrue(sql.contains("role_id in (?, ?)"), sql)
    }

    @Test
    fun `role uuid with empty resolved ids renders constant false`() {
        val sql = renderMy(compileMy(group("and", leaf(field = "role_uuid", operator = "eq", value = "role-gone"))))
        assertEquals("false", sql)
    }

    @Test
    fun `role uuid with unknown uuid is rejected`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "role_uuid", operator = "eq", value = "role-nope")))
        }
    }

    // ================================ 固定字段正向渲染 ================================

    @Test
    fun `fixed string eq and in render bound values`() {
        val sql = renderMy(
            compileMy(
                group(
                    "and",
                    leaf(field = "username", operator = "eq", value = "secretuser"),
                    leaf(field = "member_type", operator = "in", value = listOf("STANDARD", "ADMIN")),
                )
            )
        )
        assertTrue(sql.contains("identity_memberships.username = ?"), sql)
        assertTrue(sql.contains("member_type in (?, ?)"), sql)
        assertFalse(sql.contains("secretuser"), sql)
    }

    @Test
    fun `status eq renders integer bound value`() {
        val sql = renderMy(compileMy(group("and", leaf(field = "status", operator = "eq", value = 1))))
        assertTrue(sql.contains("status = ?"), sql)
        assertFalse(sql.contains("= 1"), sql)
    }

    @Test
    fun `created at supports date datetime and between`() {
        val sql = renderMy(
            compileMy(
                group(
                    "and",
                    leaf(field = "created_at", operator = "gt", value = "2026-01-01"),
                    leaf(field = "updated_at", operator = "between", value = listOf("2026-01-01", "2026-02-01T03:04:05")),
                )
            )
        )
        assertTrue(sql.contains("created_at > ?"), sql)
        assertTrue(sql.contains("updated_at between ? and ?"), sql)

        // 非法日期
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "created_at", operator = "gt", value = "not-a-date")))
        }
    }

    // ================================ 等保 P2：email/phone 盲索引 ================================

    @Test
    fun `email and phone fixed fields compile to blind index equality`() {
        // 条件树的 email/phone 等值面翻转到 *_idx 列（密文列禁止 WHERE）
        val sql = renderMy(
            compileMy(
                group(
                    "and",
                    leaf(field = "email", operator = "eq", value = "Alice@X.com"),
                    leaf(field = "phone", operator = "in", value = listOf("13800000000", "13900000000")),
                )
            )
        )
        assertTrue(sql.contains("email_idx = ?"), sql)
        assertTrue(sql.contains("phone_idx in (?, ?)"), sql)
        assertTrue(!sql.contains("email = ?"), "密文列禁止 WHERE：$sql")
        assertTrue(!sql.contains("phone = ?"), "密文列禁止 WHERE：$sql")
    }

    @Test
    fun `email and phone like is rejected as fuzzy surface removal`() {
        // 检索退化已拍板：模糊命中面移除 → 41409
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "phone", operator = "like", value = "138")))
        }
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "email", operator = "like", value = "x")))
        }
    }

    @Test
    fun `email and phone unnormalizable values are rejected`() {
        // phone 归一后为空（无任何数字）→ 无索引可查
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(field = "phone", operator = "eq", value = "abc")))
        }
    }

    // ================================ 扩展属性正向渲染 ================================

    @Test
    fun `custom text compare and emptiness render text value expr`() {
        val sql = renderPg(
            compilePg(
                group(
                    "and",
                    leaf(fieldUuid = textField.uuid, operator = "gte", value = "m"),
                    leaf(fieldUuid = textField.uuid, operator = "neq", value = "n"),
                    leaf(fieldUuid = textField.uuid, operator = "in", value = listOf("a", "b")),
                    leaf(fieldUuid = textField.uuid, operator = "is_empty"),
                )
            )
        )
        assertTrue(sql.contains("extensions->>'f_103' >= ?"), sql)
        assertTrue(sql.contains("not (extensions->>'f_103' = ?)"), sql)
        assertTrue(sql.contains("extensions->>'f_103' = ? or extensions->>'f_103' = ?"), sql)
        assertTrue(sql.contains("jsonb_exists(extensions, 'f_103')"), sql)
    }

    @Test
    fun `custom number eq renders numeric equality`() {
        val mySql = renderMy(compileMy(group("and", leaf(fieldUuid = numberField.uuid, operator = "eq", value = 5))))
        assertTrue(mySql.contains("cast(json_extract(extensions,'\$.f_101') as decimal(65,10)) >= ?"), mySql)
        assertTrue(mySql.contains("cast(json_extract(extensions,'\$.f_101') as decimal(65,10)) <= ?"), mySql)

        val pgSql = renderPg(compilePg(group("and", leaf(fieldUuid = numberField.uuid, operator = "eq", value = 5))))
        assertTrue(pgSql.contains("cast(extensions->>'f_101' as numeric) >= ?"), pgSql)
        assertTrue(pgSql.contains("cast(extensions->>'f_101' as numeric) <= ?"), pgSql)
    }

    @Test
    fun `custom date compares as strict iso date text`() {
        val sql = renderPg(compilePg(group("and", leaf(fieldUuid = dateField.uuid, operator = "gte", value = "2026-01-01"))))
        assertTrue(sql.contains("extensions->>'f_104' >= ?"), sql)

        // 非 yyyy-MM-dd 值拒绝
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = dateField.uuid, operator = "gte", value = "2026/01/01")))
        }
    }

    @Test
    fun `custom select translates option uuid to option value`() {
        val sql = renderPg(compilePg(group("and", leaf(fieldUuid = selectField.uuid, operator = "eq", value = "opt-vip"))))
        assertTrue(sql.contains("extensions->>'f_105' = ?"), sql)
        // 选项值不内联
        assertFalse(sql.contains("vip"), sql)
    }

    @Test
    fun `custom select contains_any renders containment form per dialect`() {
        val root = group("and", leaf(fieldUuid = selectField.uuid, operator = "contains_any", value = listOf("opt-vip")))

        val mySql = renderMy(compileMy(root))
        assertTrue(mySql.contains("json_contains(extensions, cast(? as json), '\$.f_105')"), mySql)
        assertFalse(mySql.contains("vip"), mySql)

        val pgSql = renderPg(compilePg(root))
        assertTrue(pgSql.contains("extensions @> cast(? as jsonb)"), pgSql)
        assertFalse(pgSql.contains("vip"), pgSql)

        // 值必须是数组形态
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = selectField.uuid, operator = "contains_any", value = "opt-vip")))
        }
    }

    @Test
    fun `number value tolerates jackson number forms`() {
        // Jackson 可能给 Long / Double / BigDecimal —— 统一转 BigDecimal
        val longForm = renderMy(compileMy(group("and", leaf(fieldUuid = numberField.uuid, operator = "gt", value = 100L))))
        assertTrue(longForm.contains("> ?"), longForm)
        val doubleForm = renderMy(compileMy(group("and", leaf(fieldUuid = numberField.uuid, operator = "lt", value = 1.5))))
        assertTrue(doubleForm.contains("< ?"), doubleForm)
        val badForm = assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            compileMy(group("and", leaf(fieldUuid = numberField.uuid, operator = "gt", value = "not-a-number")))
        }
        assertNotNull(badForm.message)
    }
}
