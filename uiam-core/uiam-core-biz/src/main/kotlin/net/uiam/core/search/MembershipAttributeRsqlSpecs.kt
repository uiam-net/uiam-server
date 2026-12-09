package net.uiam.core.search

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.impl.DSL
import org.springframework.stereotype.Component
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.attribute.AttributeValueValidator
import net.uiam.core.service.authz.IRoleUuidResolver
import net.uiam.db.tables.AuthzSubjectRoles
import net.uiam.db.tables.IdentityMemberships
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.enums.AttributeValueTypeEnum
import net.uiam.metadata.attribute.repository.AttributeRepository
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import java.math.BigDecimal
import java.time.LocalDate
import java.time.format.DateTimeParseException

/**
 * membership 列表 GET filter 的动态 RSQL specs 装配器（users/search 收敛 Stage B）。
 *
 * 把 POST /admv1/users/search 条件树的等价能力并入 GET `filter`（共享 RSQL 语法规格 v1）：
 * - `role_uuid` 伪字段：`==<uuid>` / `=in=(…)` → EXISTS；`!=<uuid>` / `=out=(…)` → NOT EXISTS
 *   （成员全无这些角色；round-2 对齐条件树 UI 矩阵）。
 *   uuid 经 [IRoleUuidResolver] 按租户翻译（未知/跨租户/已删除 → 400，与条件树路径同语义）；
 * - 空间 filterable 扩展属性伪字段：selector = 属性 uuid，值语义按 value_type 分派，
 *   JSON 谓词统一复用 [JsonPredicates]（PG `->>`/`@>` vs MySQL `json_unquote(json_extract)`/`json_contains`），
 *   与 [MembershipFilterCompiler] 同一套 SQL 形状——本类不发明新 SQL。
 *
 * 语法规格 v1（每个属性 selector）：
 * | 类型 | ==/!= | =in=/=out= | =gt= =ge= =lt= =le= | ==null/!=null |
 * |---|---|---|---|---|
 * | text | eq / not-eq；`*v*` → likeIgnoreCase+escape | OR-eq / AND-neq | 文本比较 | isEmpty / 非 |
 * | date | 同 text（值必须 yyyy-MM-dd） | 同 text | 字典序文本比较 | isEmpty / 非 |
 * | number | 数值相等（gte∧lte）/ 非 | OR / AND | 数值比较 | isEmpty / 非 |
 * | select | 选项 uuid → option_value 后 eq / 非 | OR-eq / AND-neq | 白名单拒绝 | isEmpty / 非 |
 * | multiselect | 仅 null 语义（非 null eq 拒绝，提示 =in=） | contains-any / not-contains-each | 白名单拒绝 | isEmpty / 非 |
 *
 * 装配纪律（N+1）：
 * - 属性元数据：仅当（a）filter 出现动态 selector，或（b）selector 收集失败——跨字段 OR 的
 *   legacy 平面 visitor 拒绝 OrNode，无法证明纯静态，按可能携带属性 selector **保守装配**——时
 *   做**一次** `listBySpace` 批量查询（tenant/space/软删基线由仓储保证）；
 *   纯静态 AND-only filter 零额外查询；
 * - 选项翻译：惰性 memo（[lazy]）——filter 命中选项型属性才批量 `listOptionsByFieldIds` 一次；
 * - role_uuid：每次解析单查 resolver（与 UserSearchService 同款，主键级点查）。
 *
 * selector 校验失败（不存在 / 非 filterable / 跨空间 / 空间上下文缺失）一律**不进白名单**
 * → rsqlCondition 抛标准 `Unknown filter selector` → 400（INVALID_PARAMETER）。
 *
 * 已知语法限制（rsql-parser 2.1.0 不保留引号性）：`sel=="null"` 与 `sel==null` 不可区分，
 * 均触发空语义；匹配字面字符串用 `sel==*null*` contains（OpenAPI 已注明）。
 *
 * @author UIAM Team
 * @since 2026-10-04
 */
@Component
class MembershipAttributeRsqlSpecs(
    private val dsl: DSLContext,
    private val attributeRepository: AttributeRepository,
    private val roleUuidResolver: IRoleUuidResolver? = null,
) {

    private val membership = IdentityMemberships.IDENTITY_MEMBERSHIPS

    /**
     * 按请求组装 selector 白名单：静态 SPECS + role_uuid（恒有）+ 空间 filterable 属性。
     *
     * 属性元数据查询时机：[spaceId] 非空，且（[filter] 确有动态 selector，
     * 或 selector 收集失败——见 [collectSelectors] 的 OR 保守降级，此时同样装配属性 specs）。
     */
    fun specsFor(tenantId: Long, spaceId: Long?, filter: String?): Map<String, RsqlFieldSpec<*>> {
        val base = MembershipRsqlFilterAdapter.STATIC_SPECS + ("role_uuid" to roleSpec(tenantId))
        if (spaceId == null) return base
        val (selectors, collectionFailed) = collectSelectors(filter)
        // 保守策略：selector 收集失败（含跨字段 OR——legacy 平面 walker 拒绝 OrNode）时，
        // 该 filter 无法被证明「纯静态」，按可能携带属性 selector 处理：装配全量属性 specs
        // （多付一次批量元数据查询），绝不静默丢属性 selector 让合法 OR filter 误报 Unknown selector。
        val dynamicNeeded = collectionFailed || selectors.any { it !in base }
        if (!dynamicNeeded) return base
        return base + attributeSpecs(tenantId, spaceId)
    }

    // ================================ selector 收集 ================================

    /**
     * filter 中出现的 selector 集 + 收集是否失败。
     *
     * blank filter → 空集 + false（纯静态，零查询）；平面对比序列（AND-only）正常收集；
     * 收集失败（跨字段 OR——legacy 平面 walker [RsqlFilters.parse] 拒绝 OrNode，或语法非法）
     * → 空集 + true，调用方按「可能携带属性 selector」保守装配（语法错误由编译层 rsqlCondition 报 400）。
     */
    private fun collectSelectors(filter: String?): Pair<Set<String>, Boolean> {
        if (filter.isNullOrBlank()) return emptySet<String>() to false
        val out = LinkedHashSet<String>()
        return try {
            RsqlFilters.parse(filter) { selector, _, _ -> out.add(selector) }
            out to false
        } catch (_: IllegalArgumentException) {
            emptySet<String>() to true
        }
    }

    // ================================ role_uuid 伪字段 ================================

    /**
     * role_uuid 伪字段（round-2 对齐条件树 UI 矩阵）：eq/in = EXISTS（持任一所列角色）；
     * neq/out = NOT EXISTS = 成员**全无**这些角色。未知/跨租户/已删除角色仍 40036。
     */
    private fun roleSpec(tenantId: Long): RsqlFieldSpec<Nothing> = RsqlFieldSpec.condition(
        setOf(RsqlOperator.EQ, RsqlOperator.NEQ, RsqlOperator.IN, RsqlOperator.OUT)
    ) { operator, args ->
        val ids = args.map { roleUuid ->
            roleUuidResolver?.findRoleIdByUuid(tenantId, roleUuid)
                ?: throwError(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID, "未知的角色: %s", roleUuid)
        }
        roleCondition(ids, negate = operator == RsqlOperator.NEQ || operator == RsqlOperator.OUT)
    }

    /**
     * 角色集合条件（EXISTS 及其否定）。
     *
     * 空解析集极性（防御分支；当前 [IRoleUuidResolver] 契约 null→40036 使其运行期不可达，
     * 为未来批量/可空解析形态锁定语义）：正相（eq/in）= 恒假（无角色可中）；
     * 否定（neq/out）= 恒真（「全无这些角色」对空集 vacuously true）。
     */
    internal fun roleCondition(ids: List<Long>, negate: Boolean): Condition {
        if (ids.isEmpty()) {
            return if (negate) DSL.trueCondition() else DSL.falseCondition()
        }
        val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
        val exists = DSL.exists(
            dsl.selectOne()
                .from(sr)
                .where(sr.USER_ID.eq(membership.ID))
                .and(sr.ROLE_ID.`in`(ids))
        )
        return if (negate) exists.not() else exists
    }

    // ================================ 属性伪字段 ================================

    /** 空间 filterable 属性 → selector(属性 uuid) → 伪字段 spec。一次批量查询；未知 value_type 跳过。 */
    private fun attributeSpecs(tenantId: Long, spaceId: Long): Map<String, RsqlFieldSpec<*>> {
        val fields = attributeRepository.listBySpace(tenantId, spaceId).filter { it.filterable }
        val json = JsonPredicates(dsl.dialect())
        // 选项翻译惰性 memo：filter 命中选项型属性才批量取一次（未命中零查询）
        val optionFieldIds = fields
            .filter { AttributeValueTypeEnum.fromCode(it.valueType)?.isOptionBased == true }
            .mapNotNull { it.id }
        val optionValuesByFieldId: Lazy<Map<Long, Map<String, String>>> = lazy {
            attributeRepository.listOptionsByFieldIds(optionFieldIds).mapValues { (_, options) ->
                options.mapNotNull { o ->
                    val uuid = o.uuid ?: return@mapNotNull null
                    val value = o.optionValue ?: return@mapNotNull null
                    uuid to value
                }.toMap()
            }
        }
        return fields.mapNotNull { field ->
            val id = field.id ?: return@mapNotNull null
            val valueType = AttributeValueTypeEnum.fromCode(field.valueType) ?: return@mapNotNull null
            val uuid = field.uuid ?: return@mapNotNull null
            uuid to attributeSpec(json, field, id, valueType, optionValuesByFieldId)
        }.toMap()
    }

    private fun attributeSpec(
        json: JsonPredicates,
        field: AttributeEntity,
        fieldId: Long,
        valueType: AttributeValueTypeEnum,
        options: Lazy<Map<Long, Map<String, String>>>,
    ): RsqlFieldSpec<Nothing> {
        val token = AttributeValueValidator.token(fieldId)
        return when (valueType) {
            AttributeValueTypeEnum.TEXT -> RsqlFieldSpec.condition(ALL_OPS) { op, args ->
                textCondition(json, token, field, op, args, strictDate = false)
            }
            AttributeValueTypeEnum.DATE -> RsqlFieldSpec.condition(ALL_OPS) { op, args ->
                textCondition(json, token, field, op, args, strictDate = true)
            }
            AttributeValueTypeEnum.NUMBER -> RsqlFieldSpec.condition(ALL_OPS) { op, args ->
                numberCondition(json, token, field, op, args)
            }
            AttributeValueTypeEnum.SELECT -> RsqlFieldSpec.condition(RsqlOperator.CLOSED_OPS) { op, args ->
                scalarOptionCondition(json, token, field, fieldId, op, args, options, storedAsArray = false)
            }
            AttributeValueTypeEnum.MULTISELECT -> RsqlFieldSpec.condition(RsqlOperator.CLOSED_OPS) { op, args ->
                scalarOptionCondition(json, token, field, fieldId, op, args, options, storedAsArray = true)
            }
        }
    }

    // ================================ TEXT / DATE（对照 compiler.textFieldOps） ================================

    private fun textCondition(
        json: JsonPredicates,
        token: String,
        field: AttributeEntity,
        operator: RsqlOperator,
        args: List<String>,
        strictDate: Boolean,
    ): Condition {
        fun value(raw: String): String {
            if (strictDate) {
                throwError(
                    should = runCatching { LocalDate.parse(raw) }.isFailure,
                    errorCode = ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                    "字段 [%s] 的日期值必须为 yyyy-MM-dd 格式: %s", field.fieldKey, raw
                )
            }
            return raw
        }

        /** `*v*` → 字面包含（likeIgnoreCase + ESCAPE '!'）；裸值原样（对照 unilibs compileText 语义）。 */
        fun eqCondition(raw: String): Condition {
            val v = value(raw)
            return if (raw.contains("*")) {
                val inner = RsqlFilters.containsValue(raw, field.uuid ?: token)
                json.like(token, "%${MembershipFilterCompiler.escapeLike(inner)}%")
            } else {
                json.eq(token, v)
            }
        }

        return when (operator) {
            RsqlOperator.EQ ->
                if (args.size == 1 && args[0] == NULL_LITERAL) json.isEmpty(token) else eqCondition(args[0])
            RsqlOperator.NEQ ->
                if (args.size == 1 && args[0] == NULL_LITERAL) json.isNotEmpty(token) else eqCondition(args[0]).not()
            RsqlOperator.IN -> args.map { json.eq(token, value(it)) }.reduce { a, b -> a.or(b) }
            RsqlOperator.OUT -> args.map { json.eq(token, value(it)).not() }.reduce { a, b -> a.and(b) }
            RsqlOperator.GT -> json.compareText(token, CompareOperator.GT, value(args[0]))
            RsqlOperator.GE -> json.compareText(token, CompareOperator.GTE, value(args[0]))
            RsqlOperator.LT -> json.compareText(token, CompareOperator.LT, value(args[0]))
            RsqlOperator.LE -> json.compareText(token, CompareOperator.LTE, value(args[0]))
        }
    }

    // ================================ NUMBER（对照 compiler.numberFieldOps） ================================

    private fun numberCondition(
        json: JsonPredicates,
        token: String,
        field: AttributeEntity,
        operator: RsqlOperator,
        args: List<String>,
    ): Condition {
        fun number(raw: String): BigDecimal = raw.toBigDecimalOrNull() ?: throwError(
            ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
            "字段 [%s] 的数字值不合法: %s", field.fieldKey, raw
        )

        /** 数值相等 = >=v ∧ <=v（浮点/精度安全，对照 compiler numericEq）。 */
        fun numericEq(raw: String): Condition =
            json.compareNumber(token, CompareOperator.GTE, number(raw))
                .and(json.compareNumber(token, CompareOperator.LTE, number(raw)))

        return when (operator) {
            RsqlOperator.EQ ->
                if (args.size == 1 && args[0] == NULL_LITERAL) json.isEmpty(token) else numericEq(args[0])
            RsqlOperator.NEQ ->
                if (args.size == 1 && args[0] == NULL_LITERAL) json.isNotEmpty(token) else numericEq(args[0]).not()
            RsqlOperator.IN -> args.map { numericEq(it) }.reduce { a, b -> a.or(b) }
            RsqlOperator.OUT -> args.map { numericEq(it).not() }.reduce { a, b -> a.and(b) }
            RsqlOperator.GT -> json.compareNumber(token, CompareOperator.GT, number(args[0]))
            RsqlOperator.GE -> json.compareNumber(token, CompareOperator.GTE, number(args[0]))
            RsqlOperator.LT -> json.compareNumber(token, CompareOperator.LT, number(args[0]))
            RsqlOperator.LE -> json.compareNumber(token, CompareOperator.LTE, number(args[0]))
        }
    }

    // ================================ SELECT / MULTISELECT（对照 compiler select/multiSelectFieldOps） ================================

    private fun scalarOptionCondition(
        json: JsonPredicates,
        token: String,
        field: AttributeEntity,
        fieldId: Long,
        operator: RsqlOperator,
        args: List<String>,
        options: Lazy<Map<Long, Map<String, String>>>,
        storedAsArray: Boolean,
    ): Condition {
        fun isEmptyLiteral(args: List<String>) = args.size == 1 && args[0] == NULL_LITERAL

        /** 选项 uuid → option_value（未命中 → 41409）；contains 路径再做 JSON 字符串转义（对照 compiler）。 */
        fun optionValue(raw: String): String =
            options.value[fieldId]?.get(raw) ?: throwError(
                ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                "字段 [%s] 的选项不存在: %s", field.fieldKey, raw
            )

        fun containsAny(values: List<String>): Condition = json.contains(
            token,
            values.map { MembershipFilterCompiler.escapeJsonValue(optionValue(it)) },
            ContainsMode.ANY,
            storedAsArray = storedAsArray,
        )

        return when (operator) {
            RsqlOperator.EQ -> when {
                isEmptyLiteral(args) -> json.isEmpty(token)
                storedAsArray -> throwError(
                    ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                    "字段 [%s] 不支持 ==，多选用 =in=（contains-any）表达", field.fieldKey
                )
                else -> json.eq(token, optionValue(args[0]))
            }
            RsqlOperator.NEQ -> when {
                isEmptyLiteral(args) -> json.isNotEmpty(token)
                storedAsArray -> throwError(
                    ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                    "字段 [%s] 不支持 !=，多选用 =out=（contains-none）表达", field.fieldKey
                )
                else -> json.eq(token, optionValue(args[0])).not()
            }
            // 标量（select）：OR-eq；数组（multiselect）：contains-any（@> / json_contains）
            RsqlOperator.IN ->
                if (storedAsArray) containsAny(args)
                else args.map { json.eq(token, optionValue(it)) }.reduce { a, b -> a.or(b) }
            // 标量：AND-neq；数组：not-contains-each（De Morgan 等价展开为逐值 not contains 的 AND）
            RsqlOperator.OUT ->
                if (storedAsArray) args
                    .map { json.contains(token, listOf(MembershipFilterCompiler.escapeJsonValue(optionValue(it))), ContainsMode.ANY, storedAsArray = true).not() }
                    .reduce { a, b -> a.and(b) }
                else args.map { json.eq(token, optionValue(it)).not() }.reduce { a, b -> a.and(b) }
            RsqlOperator.GT, RsqlOperator.GE, RsqlOperator.LT, RsqlOperator.LE -> throwError(
                ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID,
                "字段 [%s] 不支持操作符: %s", field.fieldKey, operator.symbol
            )
        }
    }

    companion object {
        /** 空值字面量：单参数小写 `null`（与 unilibs NULL_LITERAL 同义；引号性不被解析器保留）。 */
        private const val NULL_LITERAL = "null"

        /** text/date/number 通用算子集（全 8 算子；like 经 `*v*` 通配承载，number 通配在数值归一时拒绝）。 */
        private val ALL_OPS: Set<RsqlOperator> = RsqlOperator.entries.toSet()
    }
}
