package net.uiam.authn.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.IdentityCredentials
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /v1/user/apikeys 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 identity_credentials 真实列；`tenant_id` /
 * `membership_id` / `created_by` 故意不在白名单——创建者边界（created_by = 会话成员）
 * 与凭证类型基线由仓储层强制追加（见 CredentialRepository.pageApiKeysByFilter）。
 *
 * **无 keyword**：API Key 的 name/preview 存于 secret_metadata JSON 内容中，
 * 无跨 MySQL/PostgreSQL 一致的 JSON 路径 LIKE 方案，故 q 关键词不提供，
 * name 也不进白名单（brief 记录的放弃项）。
 *
 * 默认排序保留端点现状 `created_at desc`（补 id desc 决胜保证分页稳定）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object ApiKeyRsqlFilterAdapter {

    private val t = IdentityCredentials.IDENTITY_CREDENTIALS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "credential_type" to RsqlFieldSpec.text(t.CREDENTIAL_TYPE, RsqlOperator.CLOSED_OPS),
        "scope_type" to RsqlFieldSpec.text(t.SCOPE_TYPE, RsqlOperator.CLOSED_OPS),
        "status" to RsqlFieldSpec.int(t.STATUS),
        "expires_at" to RsqlFieldSpec.dateTime(t.EXPIRES_AT),
        "last_used_at" to RsqlFieldSpec.dateTime(t.LAST_USED_AT),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "last_used_at" to t.LAST_USED_AT,
        "expires_at" to t.EXPIRES_AT,
        "status" to t.STATUS,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：created_at desc, id desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CREATED_AT.desc(), t.ID.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** sort（`created_at,-last_used_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
