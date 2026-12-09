package net.uiam.core.search

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.impl.DSL
import org.springframework.stereotype.Component
import net.uiam.core.crypto.UiamCryptoService
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.enums.AttributeValueTypeEnum
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.query.UserSearchCondition
import net.uiam.core.domain.query.UserSearchGroup
import net.uiam.core.exception.throwError
import net.uiam.core.service.attribute.AttributeValueValidator
import net.uiam.db.tables.AuthzSubjectRoles
import net.uiam.db.tables.IdentityMemberships
import java.math.BigDecimal
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.format.DateTimeParseException

/**
 * 成员高级搜索条件树编译器（[UserSearchGroup] → jOOQ [Condition]）。
 *
 * 职责边界：
 * - 只做结构校验 + 条件编译,不查库。字段/选项/角色的翻译表由调用方（Task 14 查询服务）传入：
 *   [fieldsByUuid] ← AttributeServiceImpl.validateSearchFields 的产物（已校验 filterable + 归属）;
 *   [optionValuesByFieldId] ← 选项翻译表;[roleIdsByRoleUuid] ← role_uuid 已解析的内部 roleId。
 * - 扩展属性 JSON 谓词的方言分支统一走 [JsonPredicates]（构造入参 dsl.dialect()）,
 *   固定字段引用 jOOQ 生成表列;一切用户值经 jOOQ 绑定参数,绝不内联 SQL 文本。
 * - 等保 P2（2026-10-17）：email/phone 列密文化——两字段的等值面翻转到 `*_idx` 盲索引
 *   （归一后 HMAC），`like` 模糊命中面移除（41409）；密文列上不出现任何 WHERE 条件。
 *
 * 结构规则（违例 → [ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID] / 41409）：
 * - and/or 组不能为空;not 组恰好一个子节点;未知 logic → 41409。
 * - 节点总数（含组节点）> [MAX_NODES] 或组嵌套深度（根=1）> [MAX_DEPTH] → 41409。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Component
class MembershipFilterCompiler(
    private val dsl: DSLContext,
    private val crypto: UiamCryptoService,
) {

    private val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

    /** 一次编译内的共享上下文（方言工厂 + 翻译表）。 */
    private class CompileContext(
        val json: JsonPredicates,
        val fieldsByUuid: Map<String, AttributeEntity>,
        val optionValuesByFieldId: Map<Long, Map<String, String>>,
        val roleIdsByRoleUuid: Map<String, List<Long>>,
    )

    /**
     * @param root                 条件树根组
     * @param fieldsByUuid         fieldUuid → 字段定义（Task 10 validateSearchFields 产物）
     * @param optionValuesByFieldId fieldId → (optionUuid → optionValue) 选项翻译表
     * @param roleIdsByRoleUuid    role_uuid 叶子的已解析内部 roleId（空列表 = 角色无有效行 → 常假）
     */
    fun compile(
        root: UserSearchGroup,
        fieldsByUuid: Map<String, AttributeEntity>,
        optionValuesByFieldId: Map<Long, Map<String, String>>,
        roleIdsByRoleUuid: Map<String, List<Long>>,
    ): Condition {
        val nodeCount = countNodes(root)
        throwError(
            should = nodeCount > MAX_NODES,
            errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "搜索条件节点数超限（%d > %d）", nodeCount, MAX_NODES
        )
        val ctx = CompileContext(
            json = JsonPredicates(dsl.dialect()),
            fieldsByUuid = fieldsByUuid,
            optionValuesByFieldId = optionValuesByFieldId,
            roleIdsByRoleUuid = roleIdsByRoleUuid,
        )
        return compileGroup(root, 1, ctx)
    }

    // ================================ 组节点 ================================

    private fun compileGroup(group: UserSearchGroup, depth: Int, ctx: CompileContext): Condition {
        throwError(
            should = depth > MAX_DEPTH,
            errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "搜索条件嵌套深度超限（%d > %d）", depth, MAX_DEPTH
        )
        val children = group.conditions
        throwError(
            should = children.isEmpty(),
            errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "搜索条件组 [%s] 不能为空", group.logic
        )
        return when (group.logic.lowercase()) {
            "and" -> children.map { compileNode(it, depth, ctx) }.reduce { acc, c -> acc.and(c) }
            "or" -> children.map { compileNode(it, depth, ctx) }.reduce { acc, c -> acc.or(c) }
            "not" -> {
                throwError(
                    should = children.size != 1,
                    errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                    "not 组必须恰好包含一个子节点（当前 %d 个）", children.size
                )
                compileNode(children.first(), depth, ctx).not()
            }
            else -> throwError(
                ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                "未知的组逻辑: %s", group.logic
            )
        }
    }

    private fun compileNode(node: UserSearchCondition, depth: Int, ctx: CompileContext): Condition {
        return if (node.isGroup) {
            val inner = node.conditions.orEmpty()
            throwError(
                should = inner.isEmpty(),
                errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                "搜索条件组 [%s] 不能为空", node.logic
            )
            compileGroup(UserSearchGroup(node.logic!!, inner), depth + 1, ctx)
        } else {
            compileLeaf(node, ctx)
        }
    }

    /** 节点总数 = 组节点 + 叶子节点（含根组自身）。 */
    private fun countNodes(group: UserSearchGroup): Int =
        1 + group.conditions.sumOf { node ->
            if (node.isGroup) countNodes(UserSearchGroup(node.logic!!, node.conditions.orEmpty())) else 1
        }

    // ================================ 叶子节点分发 ================================

    private fun compileLeaf(leaf: UserSearchCondition, ctx: CompileContext): Condition {
        val operator = leaf.operator?.lowercase()
            ?: throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "叶子节点缺少 operator")
        throwError(
            should = leaf.field != null && leaf.fieldUuid != null,
            errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "field 与 field_uuid 不能同时出现"
        )
        return when {
            leaf.field != null -> compileFixedField(leaf.field!!, operator, leaf.value, ctx)
            leaf.fieldUuid != null -> compileAttribute(leaf.fieldUuid!!, operator, leaf.value, ctx)
            else -> throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "叶子节点缺少 field / field_uuid")
        }
    }

    // ================================ 固定字段 ================================

    private fun compileFixedField(name: String, op: String, value: Any?, ctx: CompileContext): Condition {
        throwError(
            should = name !in FIXED_FIELDS,
            errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "未知的固定字段: %s", name
        )
        return when (name) {
            "username" -> stringOps(t.USERNAME, "username", op, value)
            "email" -> blindIndexOps(t.EMAIL_IDX, "email", op, value) { crypto.emailIndex(it) }
            "phone" -> blindIndexOps(t.PHONE_IDX, "phone", op, value) { crypto.phoneIndex(it) }
            "display_name" -> stringOps(t.DISPLAY_NAME, "display_name", op, value)
            "member_type" -> stringOps(t.MEMBER_TYPE, "member_type", op, value, allowLike = false)
            "status" -> statusOps(op, value)
            "created_at" -> dateTimeOps(t.CREATED_AT, "created_at", op, value)
            "updated_at" -> dateTimeOps(t.UPDATED_AT, "updated_at", op, value)
            "role_uuid" -> roleOps(op, value, ctx)
            else -> throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "未知的固定字段: %s", name)
        }
    }

    /** 字符串列: eq/neq/like/in（like 为字面包含,%/_ 经 escapeLike 转义,无通配义）。 */
    private fun stringOps(
        column: org.jooq.Field<String>,
        name: String,
        op: String,
        value: Any?,
        allowLike: Boolean = true,
    ): Condition = when (op) {
        "eq" -> column.eq(valueAsString(value, name))
        "neq" -> column.ne(valueAsString(value, name))
        "like" -> {
            throwError(
                should = !allowLike,
                errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                "字段 [%s] 不支持 like", name
            )
            column.likeIgnoreCase("%${escapeLike(valueAsString(value, name))}%", '!')
        }
        "in" -> column.`in`(valueList(value, name).map { valueAsString(it, name) })
        else -> throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "字段 [%s] 不支持操作符: %s", name, op)
    }

    /**
     * 盲索引列（等保 P2）：email/phone 密文后的等值面。
     * eq/neq/in 按归一后 HMAC 编译到 `*_idx` 列；like 模糊在盲索引上不可表达 → 41409
     * （检索退化已拍板：该两字段只有精确等值，与 GET filter 的 *v* 拒绝同口径）。
     */
    private fun blindIndexOps(
        idxColumn: org.jooq.Field<String>,
        name: String,
        op: String,
        value: Any?,
        indexOf: (String) -> String?,
    ): Condition {
        fun index(v: Any?): String = indexOf(valueAsString(v, name))
            ?: throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "字段 [%s] 的值归一后为空", name)
        return when (op) {
            "eq" -> idxColumn.eq(index(value))
            "neq" -> idxColumn.ne(index(value))
            "in" -> idxColumn.`in`(valueList(value, name).map { index(it) })
            "like" -> throwError(
                ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                "字段 [%s] 不支持 like（等保 P2：该列已密文化，仅支持精确等值）", name
            )
            else -> throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "字段 [%s] 不支持操作符: %s", name, op)
        }
    }

    /** status: eq/in,值 Int（Jackson 容错:Number 统一转 Int）。 */
    private fun statusOps(op: String, value: Any?): Condition = when (op) {
        "eq" -> t.STATUS.eq(valueAsInt(value, "status"))
        "in" -> t.STATUS.`in`(valueList(value, "status").map { valueAsInt(it, "status") })
        else -> throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "字段 [status] 不支持操作符: %s", op)
    }

    /** created_at/updated_at: eq/neq/gt/gte/lt/lte/between,值 ISO 日期（转当日 00:00）或 ISO 日期时间。 */
    private fun dateTimeOps(
        column: org.jooq.Field<LocalDateTime>,
        name: String,
        op: String,
        value: Any?,
    ): Condition = when (op) {
        "eq" -> column.eq(valueAsDateTime(value, name))
        "neq" -> column.ne(valueAsDateTime(value, name))
        "gt" -> column.gt(valueAsDateTime(value, name))
        "gte" -> column.ge(valueAsDateTime(value, name))
        "lt" -> column.lt(valueAsDateTime(value, name))
        "lte" -> column.le(valueAsDateTime(value, name))
        "between" -> column.between(
            valueAsDateTime(firstOfRange(value, name), name),
            valueAsDateTime(secondOfRange(value, name), name),
        )
        else -> throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "字段 [%s] 不支持操作符: %s", name, op)
    }

    /** role_uuid: 仅 eq/in → exists(authz_subject_roles) 子查询;解析出的 ids 为空 → 常假。 */
    private fun roleOps(op: String, value: Any?, ctx: CompileContext): Condition {
        val roleUuids = when (op) {
            "eq" -> listOf(valueAsString(value, "role_uuid"))
            "in" -> valueList(value, "role_uuid").map { valueAsString(it, "role_uuid") }
            else -> throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "字段 [role_uuid] 不支持操作符: %s", op)
        }
        val ids = roleUuids.flatMap { uuid ->
            ctx.roleIdsByRoleUuid[uuid]
                ?: throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "未知的角色: %s", uuid)
        }
        if (ids.isEmpty()) {
            return DSL.falseCondition()
        }
        val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
        return DSL.exists(
            dsl.selectOne()
                .from(sr)
                .where(sr.USER_ID.eq(t.ID))
                .and(sr.ROLE_ID.`in`(ids))
        )
    }

    // ================================ 扩展属性 ================================

    private fun compileAttribute(fieldUuid: String, op: String, value: Any?, ctx: CompileContext): Condition {
        val entity = ctx.fieldsByUuid[fieldUuid]
            ?: throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "扩展属性不存在: %s", fieldUuid)
        val fieldId = entity.id
            ?: throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "扩展属性缺少 id: %s", fieldUuid)
        val valueType = AttributeValueTypeEnum.fromCode(entity.valueType)
            ?: throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "未知的字段值类型: %s", entity.valueType)
        val token = AttributeValueValidator.token(fieldId)
        return when (valueType) {
            AttributeValueTypeEnum.TEXT -> textFieldOps(token, entity, op, value, ctx.json, strictDate = false)
            AttributeValueTypeEnum.DATE -> textFieldOps(token, entity, op, value, ctx.json, strictDate = true)
            AttributeValueTypeEnum.NUMBER -> numberFieldOps(token, entity, op, value, ctx.json)
            AttributeValueTypeEnum.SELECT -> selectFieldOps(token, fieldId, entity, op, value, ctx)
            AttributeValueTypeEnum.MULTISELECT -> multiSelectFieldOps(token, fieldId, entity, op, value, ctx)
        }
    }

    /** TEXT / DATE:文本比较(eq/neq/in/like/gt/gte/lt/lte/is_empty/is_not_empty,无 between)。DATE 值必须 yyyy-MM-dd。 */
    private fun textFieldOps(
        token: String,
        entity: AttributeEntity,
        op: String,
        value: Any?,
        json: JsonPredicates,
        strictDate: Boolean,
    ): Condition {
        fun text(v: Any?): String {
            val s = valueAsString(v, entity.fieldKey ?: token)
            if (strictDate) {
                throwError(
                    should = !isValidIsoDate(s),
                    errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                    "字段 [%s] 的日期值必须为 yyyy-MM-dd 格式: %s", entity.fieldKey, s
                )
            }
            return s
        }
        return when (op) {
            "eq" -> json.eq(token, text(value))
            "neq" -> json.eq(token, text(value)).not()
            "in" -> valueList(value, entity.fieldKey ?: token)
                .map { json.eq(token, text(it)) }
                .reduce { acc, c -> acc.or(c) }
            "like" -> json.like(token, "%${escapeLike(text(value))}%")
            "gt" -> json.compareText(token, CompareOperator.GT, text(value))
            "gte" -> json.compareText(token, CompareOperator.GTE, text(value))
            "lt" -> json.compareText(token, CompareOperator.LT, text(value))
            "lte" -> json.compareText(token, CompareOperator.LTE, text(value))
            "is_empty" -> json.isEmpty(token)
            "is_not_empty" -> json.isNotEmpty(token)
            "between" -> throwError(
                ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                "字段 [%s] 不支持操作符: %s", entity.fieldKey, op
            )
            else -> throwError(
                ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                "字段 [%s] 不支持操作符: %s", entity.fieldKey, op
            )
        }
    }

    /** NUMBER:数值比较(eq/neq/in/gt/gte/lt/lte/between/is_empty/is_not_empty;无 like)。 */
    private fun numberFieldOps(
        token: String,
        entity: AttributeEntity,
        op: String,
        value: Any?,
        json: JsonPredicates,
    ): Condition {
        fun num(v: Any?): BigDecimal = valueAsBigDecimal(v, entity.fieldKey ?: token)
        fun numericEq(v: BigDecimal): Condition =
            json.compareNumber(token, CompareOperator.GTE, v)
                .and(json.compareNumber(token, CompareOperator.LTE, v))
        return when (op) {
            "eq" -> numericEq(num(value))
            "neq" -> numericEq(num(value)).not()
            "in" -> valueList(value, entity.fieldKey ?: token)
                .map { numericEq(num(it)) }
                .reduce { acc, c -> acc.or(c) }
            "gt" -> json.compareNumber(token, CompareOperator.GT, num(value))
            "gte" -> json.compareNumber(token, CompareOperator.GTE, num(value))
            "lt" -> json.compareNumber(token, CompareOperator.LT, num(value))
            "lte" -> json.compareNumber(token, CompareOperator.LTE, num(value))
            "between" -> json.compareNumber(
                token,
                CompareOperator.BETWEEN,
                num(firstOfRange(value, entity.fieldKey ?: token)),
                num(secondOfRange(value, entity.fieldKey ?: token)),
            )
            "is_empty" -> json.isEmpty(token)
            "is_not_empty" -> json.isNotEmpty(token)
            else -> throwError(
                ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                "字段 [%s] 不支持操作符: %s", entity.fieldKey, op
            )
        }
    }

    /** SELECT: eq/neq/in/contains_any;值为选项 uuid,经 optionValuesByFieldId 翻译为 option_value（未命中 → 41409）。 */
    private fun selectFieldOps(
        token: String,
        fieldId: Long,
        entity: AttributeEntity,
        op: String,
        value: Any?,
        ctx: CompileContext,
    ): Condition {
        fun optionValue(v: Any?): String {
            val optionUuid = valueAsString(v, entity.fieldKey ?: token)
            return ctx.optionValuesByFieldId[fieldId]?.get(optionUuid)
                ?: throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "字段 [%s] 的选项不存在: %s", entity.fieldKey, optionUuid)
        }
        return when (op) {
            "eq" -> ctx.json.eq(token, optionValue(value))
            "neq" -> ctx.json.eq(token, optionValue(value)).not()
            "in" -> valueList(value, entity.fieldKey ?: token)
                .map { ctx.json.eq(token, optionValue(it)) }
                .reduce { acc, c -> acc.or(c) }
            // 单值 contains_any 与 multiselect 同路径:json_contains / @> 对标量存储值即相等
            "contains_any" ->
                ctx.json.contains(token, translateOptionValues(fieldId, entity, value, ctx), ContainsMode.ANY)
            else -> throwError(
                ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                "字段 [%s] 不支持操作符: %s", entity.fieldKey, op
            )
        }
    }

    /** MULTISELECT / LABEL: contains_any/contains_all/is_empty/is_not_empty;值为选项 uuid 数组,翻译后 contains。 */
    private fun multiSelectFieldOps(
        token: String,
        fieldId: Long,
        entity: AttributeEntity,
        op: String,
        value: Any?,
        ctx: CompileContext,
    ): Condition = when (op) {
        "contains_any" -> ctx.json.contains(
            token, translateOptionValues(fieldId, entity, value, ctx), ContainsMode.ANY,
            storedAsArray = entity.valueType == AttributeValueTypeEnum.MULTISELECT.code
        )
        "contains_all" -> ctx.json.contains(
            token, translateOptionValues(fieldId, entity, value, ctx), ContainsMode.ALL,
            storedAsArray = entity.valueType == AttributeValueTypeEnum.MULTISELECT.code
        )
        "is_empty" -> ctx.json.isEmpty(token)
        "is_not_empty" -> ctx.json.isNotEmpty(token)
        else -> throwError(
            ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "字段 [%s] 不支持操作符: %s", entity.fieldKey, op
        )
    }

    /** 选项 uuid 数组 → option_value 数组（未命中 → 41409）,再经 JSON 字符串转义（防拼接出非法 JSON 绑定文档）。 */
    private fun translateOptionValues(
        fieldId: Long,
        entity: AttributeEntity,
        value: Any?,
        ctx: CompileContext,
    ): List<String> {
        val valuesByUuid = ctx.optionValuesByFieldId[fieldId].orEmpty()
        return valueList(value, entity.fieldKey ?: "field_$fieldId").map { raw ->
            val optionUuid = valueAsString(raw, entity.fieldKey ?: "field_$fieldId")
            val optionValue = valuesByUuid[optionUuid]
                ?: throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "字段 [%s] 的选项不存在: %s", entity.fieldKey, optionUuid)
            escapeJsonValue(optionValue)
        }
    }

    // ================================ 值归一（Jackson 容错） ================================

    /** 标量值 → String（String 原样;Number/Boolean 容错 toString）。 */
    private fun valueAsString(value: Any?, name: String): String = when (value) {
        is String -> value
        is Number, is Boolean -> value.toString()
        else -> throwError(
            ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "字段 [%s] 的值类型不合法,必须为字符串: %s", name, value
        )
    }

    /** 标量值 → BigDecimal（Number 或数字字符串,Jackson 的 Int/Long/Double 统一归一）。 */
    private fun valueAsBigDecimal(value: Any?, name: String): BigDecimal = when (value) {
        is BigDecimal -> value
        is Number -> runCatching { BigDecimal(value.toString()) }.getOrNull()
        is String -> value.toBigDecimalOrNull()
        else -> null
    } ?: throwError(
        ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
        "字段 [%s] 的数字值不合法: %s", name, value
    )

    /** 标量值 → Int（status,Jackson 的 Int/Long 容错）。 */
    private fun valueAsInt(value: Any?, name: String): Int = when (value) {
        is Int -> value
        is Long -> value.toInt()
        is Number -> value.toInt()
        is String -> value.toIntOrNull()
        else -> null
    } ?: throwError(
        ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
        "字段 [%s] 的整数值不合法: %s", name, value
    )

    /** 标量值 → LocalDateTime（yyyy-MM-dd 转当日 00:00;否则 ISO 日期时间）。 */
    private fun valueAsDateTime(value: Any?, name: String): LocalDateTime {
        val raw = valueAsString(value, name)
        return parseIsoDateTime(raw) ?: throwError(
            ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "字段 [%s] 的日期值不合法,必须为 yyyy-MM-dd 或 ISO 日期时间: %s", name, raw
        )
    }

    /** in/between/contains 的值必须是元素非空的数组。 */
    private fun valueList(value: Any?, name: String): List<Any?> {
        val list = value as? List<*>
            ?: throwError(
                ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                "字段 [%s] 的值必须是数组: %s", name, value
            )
        throwError(
            should = list.isEmpty(),
            errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "字段 [%s] 的值数组不能为空", name
        )
        return list
    }

    /** between 第一个值。 */
    private fun firstOfRange(value: Any?, name: String): Any? = valueList(value, name).let {
        throwError(
            should = it.size != 2,
            errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "字段 [%s] 的 between 必须恰好提供两个值（当前 %d 个）", name, it.size
        )
        it[0]
    }

    /** between 第二个值。 */
    private fun secondOfRange(value: Any?, name: String): Any? = valueList(value, name)[1]

    private fun isValidIsoDate(s: String): Boolean =
        try {
            LocalDate.parse(s); true
        } catch (_: DateTimeParseException) {
            false
        }

    private fun parseIsoDateTime(raw: String): LocalDateTime? =
        try {
            LocalDateTime.parse(raw)
        } catch (_: DateTimeParseException) {
            try {
                LocalDate.parse(raw).atStartOfDay()
            } catch (_: DateTimeParseException) {
                null
            }
        }

    companion object {
        /** 条件树节点总数上限（含组节点）。 */
        const val MAX_NODES = 100

        /** 条件树嵌套深度上限（根组 = 1）。 */
        const val MAX_DEPTH = 8

        /** 固定字段白名单。 */
        val FIXED_FIELDS: Set<String> = setOf(
            "username", "email", "phone", "display_name",
            "member_type", "status", "created_at", "updated_at", "role_uuid",
        )

        /** LIKE 字面转义（ESCAPE '!'）:先转义再包裹 %。 */
        fun escapeLike(raw: String): String = raw.replace("!", "!!").replace("%", "!%").replace("_", "!_")

        /**
         * contains 值的 JSON 字符串转义（Task 8 复审:option_value 含 " 或 \ 时,
         * 未转义会拼出非法 JSON 绑定文档）。只处理影响 JSON 语法安全的字符:
         * `\` → `\\`、`"` → `\"`、控制字符 → \n/\r/\t/\b/\f 或 \uXXXX。
         */
        fun escapeJsonValue(raw: String): String = buildString(raw.length + 8) {
            for (c in raw) {
                when (c) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    '\b' -> append("\\b")
                    '\u000C' -> append("\\f")
                    else -> if (c < ' ') append("\\u%04x".format(c.code)) else append(c)
                }
            }
        }
    }
}
