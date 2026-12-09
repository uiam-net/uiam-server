package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import org.jooq.impl.DSL
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.IdentityIdentitySources
import net.uiam.db.tables.TenantSpaces.TENANT_SPACES
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /sysv1/identity-sources 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 DB 列名；`tenant_id` 故意不在白名单——
 * 租户基线谓词由仓储层强制追加（IdentitySourceRepository.pageIdentitySourcesByFilter）。
 * `config`（JSON 连接配置）不开放查询。默认排序保留该端点现状：`created_at desc`。
 *
 * 桥接域扩展（legacy ERP sidecar bridge）：主权模式/隧道状态（封闭值域）、
 * 透传/回写开关（bool）与 `space_uuid`（jOOQ 标量子查询字段——
 * `identity_identity_sources.space_id → tenant_spaces.uuid`，可移植 SQL，无方言分支）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object IdentitySourceRsqlFilterAdapter {

    private val t = IdentityIdentitySources.IDENTITY_IDENTITY_SOURCES

    /**
     * space_uuid 伪列：标量子查询（select tenant_spaces.uuid from tenant_spaces
     * where tenant_spaces.id = identity_identity_sources.space_id）。
     *
     * 注意必须用无别名的 [asField]：带别名的 `asField("space_uuid")` 在 WHERE 上下文
     * 只渲染别名本身（`"space_uuid" = ?`，无此列），无别名才渲染出完整标量子查询
     * （双库均可移植，实测 jOOQ 3.21 渲染行为）。
     */
    private val SPACE_UUID_FIELD: Field<String> = DSL.select(TENANT_SPACES.UUID)
        .from(TENANT_SPACES)
        .where(TENANT_SPACES.ID.eq(t.SPACE_ID))
        .asField()

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "name" to RsqlFieldSpec.text(t.NAME),
        "code" to RsqlFieldSpec.text(t.CODE),
        "type" to RsqlFieldSpec.text(t.TYPE, RsqlOperator.CLOSED_OPS),
        "status" to RsqlFieldSpec.short(t.STATUS),
        "sync_enabled" to RsqlFieldSpec.bool(t.SYNC_ENABLED),
        "last_synced_at" to RsqlFieldSpec.dateTime(t.LAST_SYNCED_AT),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT),
        "sovereignty_mode" to RsqlFieldSpec.text(t.SOVEREIGNTY_MODE, RsqlOperator.CLOSED_OPS),
        "tunnel_status" to RsqlFieldSpec.text(t.TUNNEL_STATUS, RsqlOperator.CLOSED_OPS),
        "pass_through_auth_enabled" to RsqlFieldSpec.bool(t.PASS_THROUGH_AUTH_ENABLED),
        "writeback_enabled" to RsqlFieldSpec.bool(t.WRITEBACK_ENABLED),
        "space_uuid" to RsqlFieldSpec.text(SPACE_UUID_FIELD)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "name" to t.NAME,
        "code" to t.CODE,
        "id" to t.ID,
        "sovereignty_mode" to t.SOVEREIGNTY_MODE,
        "tunnel_status" to t.TUNNEL_STATUS,
        "last_heartbeat_at" to t.LAST_HEARTBEAT_AT
    )

    /** 默认排序（端点现状）：created_at desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CREATED_AT.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 名称/编码的关键词 contains（name/code 的 OR）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.NAME, t.CODE)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`code,-created_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
