package net.uiam.audit.service

import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import tech.zhenbei.unilibs.rest.pagination.PageResult
import org.jooq.Condition
import org.jooq.SortField

/**
 * 审计日志服务接口
 *
 * @author UIAM Team
 */
interface IAuditLogService {

    /**
     * 保存审计日志
     */
    fun save(auditLog: AuditLogEntity): AuditLogEntity

    /**
     * 异步保存审计日志
     */
    fun saveAsync(auditLog: AuditLogEntity)

    /**
     * 记录认证审计日志
     */
    fun logAuthentication(
        action: AuditActionEnum,
        userId: Long?,
        username: String?,
        success: Boolean,
        clientIp: String?,
        userAgent: String?,
        errorMessage: String? = null
    )

    /**
     * 记录数据操作审计日志
     */
    fun logDataOperation(
        action: AuditActionEnum,
        module: String,
        targetType: String,
        targetId: Long?,
        targetName: String?,
        beforeData: String? = null,
        afterData: String? = null,
        description: String? = null
    )

    /**
     * 记录权限变更审计日志
     */
    fun logAuthorization(
        action: AuditActionEnum,
        targetUserId: Long,
        targetUsername: String,
        roleOrPermission: String,
        description: String? = null
    )

    /**
     * 分页查询审计日志（完整版）
     */
    fun queryPage(
        tenantCode: String?,
        auditType: AuditTypeEnum?,
        action: AuditActionEnum?,
        module: String?,
        userId: String?,
        result: String?,
        keyword: String?,
        startTime: java.time.LocalDateTime?,
        endTime: java.time.LocalDateTime?,
        pageNum: Int,
        pageSize: Int
    ): PageResult<AuditLogEntity>

    /**
     * 分页查询审计日志（统一查询标准入口）。
     *
     * [extraCondition] 为 AuditLogRsqlFilterAdapter 编译产物（filter/q），
     * tenant_code 谓词仍由服务层按调用方解析结果追加（跨租户安全闸在 controller）。
     */
    fun queryPageByFilter(
        tenantCode: String?,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Int,
        pageSize: Int
    ): PageResult<AuditLogEntity>

    /**
     * 根据追踪 ID 查询
     */
    fun findByTraceId(traceId: String): List<AuditLogEntity>

    /**
     * 按租户取每个用户名最后一次成功登录时间（identity-nl-query P17）。
     *
     * 口径：sys_logs 中 action=LOGIN 且 result=SUCCESS 的行按 username 聚合
     * MAX(created_at)——最后成功登录的近似源（@Audited(LOGIN) 落行口径）。
     * 只含租户内有登录记录的用户名；无记录的成员由调用方按「从未登录」处理。
     */
    fun findLastSuccessfulLogins(tenantCode: String): Map<String, java.time.LocalDateTime>

    /**
     * 根据用户 ID 查询最近的操作记录
     */
    fun findRecentByUserId(userId: String, limit: Int = 20): List<AuditLogEntity>

    /**
     * 根据 ID 查询审计日志详情
     */
    fun getById(id: String): AuditLogEntity?

    /**
     * 获取审计日志统计
     */
    fun getStatistics(tenantCode: String?): AuditLogStats
}

/**
 * 审计日志统计
 */
data class AuditLogStats(
    val totalLogs: Long,
    val successLogs: Long,
    val failureLogs: Long,
    val todayLogs: Long,
    val avgDuration: Long
)
