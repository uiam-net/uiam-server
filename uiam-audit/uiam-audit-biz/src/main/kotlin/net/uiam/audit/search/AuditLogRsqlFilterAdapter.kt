package net.uiam.audit.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import org.jooq.impl.DSL
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.SysLogs
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /sysv1/audit-logs 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * - `tenant_code` 故意不是 selector：跨租户查询的安全闸（resolveTenantCode/系统管理员判定）
 *   在 controller 层，查询语言不能绕过；
 * - `user_id` 接受成员 uuid 或内部数字 id，经 [AuditIdentifierResolver] 解析；
 *   解析失败保持旧语义——空结果（falseCondition）而非报错。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object AuditLogRsqlFilterAdapter {

    /** user_id 解析失败的内部信号。 */
    private class UserUnresolvedException(identifier: String) : RuntimeException(identifier)

    private val t = SysLogs.SYS_LOGS

    private val BASE_SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "audit_type" to RsqlFieldSpec.of(t.AUDIT_TYPE, RsqlOperator.CLOSED_OPS) { raw ->
            AuditTypeEnum.entries.firstOrNull { it.name.equals(raw, ignoreCase = true) }?.code
                ?: throw IllegalArgumentException("Invalid audit_type value: $raw")
        },
        "action" to RsqlFieldSpec.of(t.ACTION, RsqlOperator.CLOSED_OPS) { raw ->
            AuditActionEnum.entries.firstOrNull { it.name.equals(raw, ignoreCase = true) }?.code
                ?: throw IllegalArgumentException("Invalid action value: $raw")
        },
        "module" to RsqlFieldSpec.text(t.MODULE),
        "result" to RsqlFieldSpec.text(t.RESULT, RsqlOperator.CLOSED_OPS),
        "username" to RsqlFieldSpec.text(t.USERNAME),
        "subject_type" to RsqlFieldSpec.text(t.SUBJECT_TYPE, RsqlOperator.CLOSED_OPS),
        "target_type" to RsqlFieldSpec.text(t.TARGET_TYPE),
        "target_id" to RsqlFieldSpec.of(t.TARGET_ID, setOf(RsqlOperator.EQ, RsqlOperator.IN)) { raw ->
            raw.toLongOrNull() ?: throw IllegalArgumentException("Invalid target_id value: $raw")
        },
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "created_at" to t.CREATED_AT,
        "id" to t.ID
    )

    /** 默认排序（基线标准）：created_at desc, id desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CREATED_AT.desc(), t.ID.desc())

    /**
     * filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤。
     *
     * [userResolver] 注入 uuid → 内部 id 的解析（controller 传 AuditIdentifierResolver）；
     * user_id 解析失败 → falseCondition（空结果，旧语义）。
     */
    fun parse(filter: String?, userResolver: (String) -> Long?): Condition? {
        val specs = BASE_SPECS + mapOf(
            "user_id" to RsqlFieldSpec.of(t.USER_ID, setOf(RsqlOperator.EQ, RsqlOperator.IN)) { raw ->
                userResolver(raw) ?: throw UserUnresolvedException(raw)
            }
        )
        return try {
            rsqlCondition(filter, specs)
        } catch (_: UserUnresolvedException) {
            DSL.falseCondition()
        } catch (e: IllegalArgumentException) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
        }
    }

    /** q → 模块/描述/用户名的关键词 contains。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.MODULE, t.DESCRIPTION, t.USERNAME)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort → 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
