package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.crypto.UiamCryptoHolder
import net.uiam.core.crypto.UiamCryptoService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.IdentityMemberships
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/users 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 DB 列名；`tenant_id` / `space_id` 故意不在白名单——
 * 租户上下文来自会话（RequestContext），不由查询语言表达（通用形态规则）。
 * 排序产物为 jOOQ [SortField]，不拼接 SQL 文本；默认 `created_at desc, id desc`。
 *
 * 等保 P2（2026-10-17）：email/phone 列已密文化（AES-256-GCM 随机 IV，密文不可等值/模糊
 * 比较），两 selector 的等值面整体翻转到 `*_idx` 盲索引列（HMAC-SHA256 确定性，归一后入函数）
 * ——检索退化已拍板，**只有精确等值**：`==` / `!=` / `=in=` / `=out=` 按盲索引编译，
 * `*v*` contains 通配（模糊命中面）一律 400。密文列（EMAIL/PHONE）上不出现任何 WHERE 条件。
 *
 * 动态 specs（users/search 收敛 Stage B）：静态白名单之外，GET 端点经
 * [MembershipAttributeRsqlSpecs.specsFor] 按请求合并 `role_uuid` 伪字段与空间
 * filterable 扩展属性 selectors（selector = 属性 uuid，语法规格 v1 全集）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object MembershipRsqlFilterAdapter {

    private val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

    /**
     * 静态 selector 白名单（扩展属性 selectors 由 [MembershipAttributeRsqlSpecs] 按请求并入）。
     *
     * 算子矩阵对齐 POST 条件树 UI（round-2，2026-10-04）：
     * - username/display_name：text 全封闭集 {EQ,NEQ,IN,OUT}（IN=原始串 in、
     *   OUT=notIn，unilibs compileText 原生编译）+ `*v*` contains；树 UI 的 not-in 经
     *   发射端 De Morgan 归约为 `=out=`；
     * - email/phone（等保 P2）：盲索引等值族 {EQ,NEQ,IN,OUT}——值经归一 + HMAC 后绑到
     *   `*_idx` 列，`*v*` contains 拒绝（见 [blindIndexSpec]）；
     * - created_at/updated_at：RANGE_OPS + {EQ,NEQ}（树 UI 允许 eq/neq/gt/gte/lt/lte；
     *   between 发射端展开为 ge+le）；
     * - status/member_type/external_id：CLOSED_OPS（树 UI 矩阵 eq/neq/in 内含）。
     */
    internal val STATIC_SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "status" to RsqlFieldSpec.int(t.STATUS),
        "member_type" to RsqlFieldSpec.text(t.MEMBER_TYPE, RsqlOperator.CLOSED_OPS),
        "username" to RsqlFieldSpec.text(t.USERNAME, RsqlOperator.CLOSED_OPS),
        "email" to blindIndexSpec("email", t.EMAIL_IDX),
        "phone" to blindIndexSpec("phone", t.PHONE_IDX),
        "display_name" to RsqlFieldSpec.text(t.DISPLAY_NAME, RsqlOperator.CLOSED_OPS),
        "external_id" to RsqlFieldSpec.text(t.EXTERNAL_ID, RsqlOperator.CLOSED_OPS),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT, RsqlOperator.RANGE_OPS + setOf(RsqlOperator.EQ, RsqlOperator.NEQ)),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT, RsqlOperator.RANGE_OPS + setOf(RsqlOperator.EQ, RsqlOperator.NEQ))
    )

    private val SORT_FIELDS: Map<String, org.jooq.Field<*>> = mapOf(
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "username" to t.USERNAME,
        "display_name" to t.DISPLAY_NAME,
        "id" to t.ID
    )

    /** 默认排序（基线标准）：created_at desc, id desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CREATED_AT.desc(), t.ID.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = parse(filter, STATIC_SPECS)

    /** filter + 按请求组装的 selector 白名单 → [Condition]；错误出口与静态版一致（INVALID_PARAMETER）。 */
    fun parse(filter: String?, specs: Map<String, RsqlFieldSpec<*>>): Condition? = try {
        rsqlCondition(filter, specs)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /**
     * q → 身份文本字段的关键词 contains（username/display_name 的 OR）。
     *
     * 等保 P2：email/phone 已密文化，contains（模糊）在盲索引上不可表达——两列退出
     * q 命中面（检索退化已拍板）；按手机号/邮箱找人的唯一路径是 filter 精确等值。
     */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.USERNAME, t.DISPLAY_NAME)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`created_at,-username`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }

    // ================================ 盲索引 spec（等保 P2） ================================

    /**
     * email/phone 的盲索引伪字段 spec：值经归一 + HMAC 后绑到 [idxColumn]。
     *
     * 算子族 {EQ,NEQ,IN,OUT}（原 text 全封闭集不变，仅列翻转）；`*v*` contains 通配在
     * 盲索引上不可表达，显式拒绝（400，比静默零命中可诊断）。伪字段 compile 抛出的
     * [IllegalArgumentException] 由 [parse] 统一翻译为 INVALID_PARAMETER。
     * 盲索引经 [UiamCryptoHolder] 静态取用（本类是 object，拿不到 Spring bean），
     * 每次编译时现取——装配早于任何请求。
     */
    private fun blindIndexSpec(selector: String, idxColumn: Field<String>): RsqlFieldSpec<Nothing> =
        RsqlFieldSpec.condition(RsqlOperator.CLOSED_OPS) { operator, args ->
            val crypto = UiamCryptoHolder.require()
            if (args.any { it.isBlank() }) {
                throw IllegalArgumentException("$selector 过滤值不能为空")
            }
            if (args.any { it.contains("*") }) {
                throw IllegalArgumentException(
                    "$selector 仅支持精确等值（==/!=/=in=/=out=），不支持 *v* 模糊匹配" +
                        "（等保 P2：该列已密文化，模糊检索面已按整改口径移除）"
                )
            }
            val indexes = args.map { raw -> blindIndexOf(crypto, selector, raw) }
            when (operator) {
                RsqlOperator.EQ -> idxColumn.eq(indexes.first())
                RsqlOperator.NEQ -> idxColumn.ne(indexes.first())
                RsqlOperator.IN -> idxColumn.`in`(indexes)
                RsqlOperator.OUT -> idxColumn.notIn(indexes)
                else -> throw IllegalArgumentException("$selector supports == != =in= =out= only")
            }
        }

    /** selector 名分派归一 + HMAC（phone = E.164 归一；email = trim+小写归一）。 */
    internal fun blindIndexOf(crypto: UiamCryptoService, selector: String, raw: String): String =
        when (selector) {
            "phone" -> crypto.phoneIndex(raw)
            "email" -> crypto.emailIndex(raw)
            else -> throw IllegalArgumentException("Unknown blind index selector: $selector")
        } ?: throw IllegalArgumentException("$selector 过滤值归一后为空")
}
