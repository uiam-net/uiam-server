package net.uiam.job.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.JobDefinitions
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /sysv1/jobs 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * job_definitions 是平台级表（无租户作用域），selector 全量开放展示列。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
object JobDefinitionRsqlFilterAdapter {

    private val t = JobDefinitions.JOB_DEFINITIONS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "handler_name" to RsqlFieldSpec.text(t.HANDLER_NAME),
        "display_name" to RsqlFieldSpec.text(t.DISPLAY_NAME),
        "kind" to RsqlFieldSpec.text(t.KIND),
        "trigger_policy" to RsqlFieldSpec.text(t.TRIGGER_POLICY),
        "log_policy" to RsqlFieldSpec.text(t.LOG_POLICY),
        "enabled" to RsqlFieldSpec.bool(t.ENABLED),
        "biz_ref" to RsqlFieldSpec.bool(t.BIZ_REF),
        "domain_tag" to RsqlFieldSpec.text(t.DOMAIN_TAG),
        "created_by" to RsqlFieldSpec.text(t.CREATED_BY),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT),
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "handler_name" to t.HANDLER_NAME,
        "display_name" to t.DISPLAY_NAME,
        "kind" to t.KIND,
        "enabled" to t.ENABLED,
        "domain_tag" to t.DOMAIN_TAG,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "id" to t.ID,
    )

    /** 默认排序：handler_name asc（console 目录式列表） */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.HANDLER_NAME.asc(), t.ID.asc())

    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.DISPLAY_NAME, t.HANDLER_NAME, t.DESCRIPTION)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}

/**
 * /sysv1/jobs/executions 列表的 RSQL filter 适配器。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
object JobExecutionLogRsqlFilterAdapter {

    private val t = net.uiam.db.tables.JobExecutionLogs.JOB_EXECUTION_LOGS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "handler_name" to RsqlFieldSpec.text(t.HANDLER_NAME),
        "success" to RsqlFieldSpec.bool(t.SUCCESS),
        "execute_index" to RsqlFieldSpec.int(t.EXECUTE_INDEX),
        "begin_at" to RsqlFieldSpec.dateTime(t.BEGIN_AT),
        "end_at" to RsqlFieldSpec.dateTime(t.END_AT),
        "trigger_source" to RsqlFieldSpec.text(t.TRIGGER_SOURCE),
        "triggered_by" to RsqlFieldSpec.text(t.TRIGGERED_BY),
        "request_uuid" to RsqlFieldSpec.text(t.REQUEST_UUID),
        "instance_uuid" to RsqlFieldSpec.text(t.INSTANCE_UUID),
        "biz_ref" to RsqlFieldSpec.text(t.BIZ_REF),
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "begin_at" to t.BEGIN_AT,
        "end_at" to t.END_AT,
        "handler_name" to t.HANDLER_NAME,
        "id" to t.ID,
    )

    /** 默认排序：begin_at desc + id desc（同毫秒决胜保证分页稳定） */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.BEGIN_AT.desc(), t.ID.desc())

    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.HANDLER_NAME, t.HANDLER_PARAM, t.RESULT)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}

/**
 * /sysv1/job-instances 列表的 RSQL filter 适配器。
 *
 * tenant_id 刻意不在白名单（雪花租户键永不对外；租户过滤待租户任务落地时
 * 以 tenant_uuid 选择器 + 服务端解析方式补）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
object JobInstanceRsqlFilterAdapter {

    private val t = net.uiam.db.tables.JobInstances.JOB_INSTANCES

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "kind" to RsqlFieldSpec.text(t.KIND),
        "handler_name" to RsqlFieldSpec.text(t.HANDLER_NAME),
        "status" to RsqlFieldSpec.text(t.STATUS),
        "domain_status" to RsqlFieldSpec.text(t.DOMAIN_STATUS),
        "biz_ref" to RsqlFieldSpec.text(t.BIZ_REF),
        "trigger_source" to RsqlFieldSpec.text(t.TRIGGER_SOURCE),
        "begin_at" to RsqlFieldSpec.dateTime(t.BEGIN_AT),
        "end_at" to RsqlFieldSpec.dateTime(t.END_AT),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "kind" to t.KIND,
        "status" to t.STATUS,
        "begin_at" to t.BEGIN_AT,
        "end_at" to t.END_AT,
        "created_at" to t.CREATED_AT,
        "id" to t.ID,
    )

    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CREATED_AT.desc(), t.ID.desc())

    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.KIND, t.BIZ_REF, t.MESSAGE)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
