package net.uiam.audit.controller.system

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.audit.domain.query.FindRecentByUserIdQuery
import net.uiam.audit.domain.query.QueryPageQuery
import net.uiam.audit.domain.resp.AuditLogResp
import net.uiam.audit.domain.resp.AuditLogStatsResp
import net.uiam.audit.search.AuditLogRsqlFilterAdapter
import net.uiam.audit.service.AuditIdentifierResolver
import net.uiam.audit.service.AuditLogViewAssembler
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import net.uiam.authz.annotation.RequiresDataPermission
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.util.SecurityUtils
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

/**
 * 管理端 - 审计日志查询控制器
 *
 * 提供审计日志的查询功能：
 * - 分页查询
 * - 按追踪ID查询
 * - 按用户ID查询最近记录
 * - 获取统计数据
 * - 获取详情
 *
 * 路径前缀：/sysv1/audit-logs
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Tag(name = "📋 审计日志", description = "审计日志查询、统计分析")
@RestController
@RequestMapping("/sysv1/audit-logs")
class AuditLogController(
    private val auditLogService: IAuditLogService,
    private val auditLogViewAssembler: AuditLogViewAssembler,
    private val identifierResolver: AuditIdentifierResolver
) {

    private fun isSystemAdmin(): Boolean = SecurityUtils.hasRole("system_admin")

    // Resolve tenant context for queries
    private fun resolveTenantCode(requestedTenantCode: String?): String? {
        if (isSystemAdmin()) {
            return requestedTenantCode // System admin can query any or all (if null)
        }
        return RequestContext.getTenantCode().ifBlank {
            throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "无法获取当前租户代码")
        }
    }

    /**
     * 分页查询审计日志（统一查询标准）
     *
     * 标准参数：q(关键词) / filter(RSQL: audit_type/action/module/result/username/user_id/created_at) /
     * sort(如 -created_at) / page / size；
     * QueryPageQuery 的既有字段（tenantCode/auditType/.../pageNum/pageSize）为兼容旧参数，
     * 与标准参数合并而非互斥。tenantCode 仍走 resolveTenantCode 安全闸。
     */
    @GetMapping
    @RequiresPermission(value = ["system:audit:list", "tenant:audit:view"])
    @RequiresDataPermission(column = "internalUserId")
    @Operation(
        summary = "分页查询审计日志",
        description = "支持多条件过滤的审计日志查询（q/filter/sort 标准参数 + 兼容旧参数；targetId/targetType 按应用时间线过滤）"
    )
    fun queryPage(
        query: QueryPageQuery,
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Int?,
        @RequestParam(required = false) size: Int?,
        @RequestParam(required = false) targetId: String? = null,
        @RequestParam(required = false) targetType: String? = null
    ): PageResult<AuditLogResp> {
        val tenantCode = resolveTenantCode(query.tenantCode)

        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                query.auditType?.let { "audit_type==$it" },
                query.action?.let { "action==$it" },
                query.module?.takeIf { it.isNotBlank() }?.let { "module==$it" },
                query.userId?.takeIf { it.isNotBlank() }?.let { "user_id==$it" },
                query.result?.takeIf { it.isNotBlank() }?.let { "result==$it" },
                query.startTime?.let { "created_at=ge=$it" },
                query.endTime?.let { "created_at=le=$it" },
                targetId?.takeIf { it.isNotBlank() }?.let { "target_id==$it" },
                targetType?.takeIf { it.isNotBlank() }?.let { "target_type==$it" }
            )
        )
        val extra = listOfNotNull(
            AuditLogRsqlFilterAdapter.parse(effectiveFilter, identifierResolver::resolveUserInternalId),
            AuditLogRsqlFilterAdapter.keyword(q ?: query.keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }

        val pageResult = auditLogService.queryPageByFilter(
            tenantCode = tenantCode,
            extraCondition = extra,
            orderBy = AuditLogRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage((page ?: query.pageNum)?.toLong()).toInt(),
            pageSize = PageRequests.clampSize((size ?: query.pageSize)?.toLong()).toInt()
        )
        return pageResult.map(auditLogViewAssembler::toResp)
    }

    /**
     * 获取审计日志统计
     *
     * GET /sysv1/audit-logs/stats
     */
    @GetMapping("/stats")
    @RequiresPermission(value = ["system:audit:list", "tenant:audit:view"])
    @Operation(summary = "获取审计日志统计", description = "获取日志总数、成功数、失败数、今日日志数、平均耗时等统计信息")
    fun getStats(): AuditLogStatsResp {
        val tenantCode = resolveTenantCode(null)
        val stats = auditLogService.getStatistics(tenantCode)

        return AuditLogStatsResp(
            totalLogs = stats.totalLogs,
            successLogs = stats.successLogs,
            failureLogs = stats.failureLogs,
            todayLogs = stats.todayLogs,
            avgDuration = stats.avgDuration
        )
    }

    /**
     * 根据追踪 ID 查询审计日志
     *
     * GET /sysv1/audit-logs/trace/{traceId}
     */
    @GetMapping("/trace/{traceId}")
    @Operation(summary = "根据追踪ID查询", description = "查询同一请求的所有审计日志")
    fun findByTraceId(
        @Parameter(description = "追踪ID") @PathVariable traceId: String
    ): PageResult<AuditLogResp> {
        if (!isSystemAdmin()) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "仅系统管理员可使用 Trace ID 查询")
        }
        return (auditLogService.findByTraceId(traceId).map(auditLogViewAssembler::toResp)).toPageAll()
    }

    /**
     * 根据用户 ID 查询最近的操作记录
     *
     * GET /sysv1/audit-logs/user/{userId}/recent
     */
    @GetMapping("/user/{userId}/recent")
    @Operation(summary = "查询用户最近操作", description = "获取指定用户的最近操作记录")
    @Deprecated("读碎片；改用 GET /sysv1/audit-logs?filter=...&sort=-created_at&size=N。一个发布周期后移除")
    fun findRecentByUserId(
        @Parameter(description = "用户ID") @PathVariable userId: String,
        query: FindRecentByUserIdQuery
    ): PageResult<AuditLogResp> {
        if (!isSystemAdmin()) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "仅系统管理员可使用 User ID 直接查询跨租户日志")
        }
        return (auditLogService.findRecentByUserId(userId, query.limit).map(auditLogViewAssembler::toResp)).toPageAll()
    }

    /**
     * 获取审计日志详情
     *
     * GET /sysv1/audit-logs/{id}
     */
    @GetMapping("/{id}")
    @Operation(summary = "获取审计日志详情", description = "根据ID查询单条审计日志详情")
    fun getById(
        @Parameter(description = "日志ID") @PathVariable id: String
    ): AuditLogResp {
        val tenantCode = resolveTenantCode(null)
        val log = auditLogService.getById(id)
            ?: throw NoSuchElementException("审计日志不存在: $id")

        // 租户隔离检查
        if (tenantCode != null && log.tenantCode != tenantCode) {
            throw NoSuchElementException("审计日志不存在: $id")
        }

        return auditLogViewAssembler.toResp(log)
    }
}
