package net.uiam.authz.service.impl

import org.springframework.stereotype.Service
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum.ACTIVE
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum.DORMANT
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum.NEVER_USED
import net.uiam.authz.domain.resp.PermissionUsageAnalysisResp
import net.uiam.authz.domain.resp.PermissionUsageSummaryResp
import net.uiam.authz.repository.PermissionUsageAnalysisRepository
import net.uiam.authz.repository.PermissionUsageAnalysisRepository.AnalysisRow
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime

/**
 * 权限使用分析服务（permission-usage-analysis S5）。
 *
 * 只读；分类口径与仓储 SQL 下推条件必须一致（服务测试钉死）：
 * NEVER_USED=无使用行 / ACTIVE=last_used_at >= since / DORMANT=有历史使用且早于 since。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
@Service
class PermissionUsageAnalysisService(
    private val repository: PermissionUsageAnalysisRepository
) {

    companion object {
        const val DEFAULT_WINDOW_DAYS = 30
        const val MAX_WINDOW_DAYS = 365
    }

    /** 分页查询权限使用分析行（status 筛选在 SQL 内下推，保证分页正确） */
    fun pageAnalysis(
        tenantId: Long,
        days: Int?,
        status: String?,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<PermissionUsageAnalysisResp> {
        val windowDays = clampDays(days)
        val since = LocalDateTime.now().minusDays(windowDays.toLong())
        val statusEnum = parseStatus(status)
        val page = repository.pagePermissionUsageAnalysis(tenantId, since, statusEnum, pageNum, pageSize)
        return PageResult.of(
            page.data.map { it.toResp(since) },
            page.pagination.total,
            pageNum,
            pageSize,
        )
    }

    /** 汇总：状态计数 + 未归因端点数 */
    fun summary(tenantId: Long, days: Int?): PermissionUsageSummaryResp {
        val windowDays = clampDays(days)
        val since = LocalDateTime.now().minusDays(windowDays.toLong())
        val rows = repository.listPermissionUsageAnalysis(tenantId, since)
        val byStatus = rows.groupingBy { classify(it, since) }.eachCount()
        return PermissionUsageSummaryResp(
            windowDays = windowDays,
            boundPermissionCount = rows.size,
            activeCount = byStatus[ACTIVE] ?: 0,
            dormantCount = byStatus[DORMANT] ?: 0,
            neverUsedCount = byStatus[NEVER_USED] ?: 0,
            unattributedEndpointCount = repository.countUnattributedEndpoints(tenantId),
        )
    }

    private fun clampDays(days: Int?): Int = (days ?: DEFAULT_WINDOW_DAYS).coerceIn(1, MAX_WINDOW_DAYS)

    private fun parseStatus(status: String?): PermissionUsageStatusEnum? =
        status?.takeIf { it.isNotBlank() }?.let {
            PermissionUsageStatusEnum.fromCode(it.trim().uppercase())
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无效的使用状态筛选: %s", it)
        }

    /** 分类口径（与仓储 statusCondition 一一对应；!isBefore 即 SQL 的 >=） */
    internal fun classify(row: AnalysisRow, since: LocalDateTime): PermissionUsageStatusEnum = when {
        row.totalUseCount <= 0L -> NEVER_USED
        row.lastUsedAt?.let { !it.isBefore(since) } == true -> ACTIVE
        else -> DORMANT
    }

    private fun AnalysisRow.toResp(since: LocalDateTime): PermissionUsageAnalysisResp =
        PermissionUsageAnalysisResp(
            permissionUuid = permissionUuid,
            code = code,
            name = name,
            type = type,
            category = category,
            method = method,
            path = path,
            roleCount = roleCount,
            totalUseCount = totalUseCount,
            memberCount = memberCount,
            activeMemberCount = activeMemberCount,
            lastUsedAt = lastUsedAt,
            usageStatus = classify(this, since).code,
        )
}
