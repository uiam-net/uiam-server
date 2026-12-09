package net.uiam.audit.service.impl

import net.uiam.audit.domain.entity.SecurityAlertEntity
import net.uiam.audit.domain.event.SecurityAlertEvent
import net.uiam.audit.repository.SecurityAlertRepository
import net.uiam.audit.search.SecurityAlertRsqlFilterAdapter
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.OffsetDateTime

/**
 * 安全告警 Service
 *
 * 提供告警 CRUD + 处置，以及便捷的"记录告警"方法，供登录/审计链路调用：
 * - [recordBruteForce] 暴力破解
 * - [recordAbnormalLocation] 异地登录
 * - [recordIpBlacklistHit] 命中 IP 黑名单
 * - [recordPrivilegeEscalation] 特权变更异常（自授权/高频授权/深夜授权）
 *
 * 告警写入后发布 [SecurityAlertEvent]，由 `AuditWebhookEventListener` 消费并推送 `security.alert` webhook。
 *
 * @author UIAM Team
 */
@Service
open class SecurityAlertServiceImpl(
    private val repository: SecurityAlertRepository,
    private val eventPublisher: ApplicationEventPublisher
) {

    open fun getById(id: Long): SecurityAlertEntity =
        repository.findById(id) ?: throwError(ErrorCodeEnum.SECURITY_ALERT_NOT_FOUND)

    open fun getByUuid(uuid: String): SecurityAlertEntity =
        repository.findByUuid(uuid) ?: throwError(ErrorCodeEnum.SECURITY_ALERT_NOT_FOUND)

    /**
     * 分页查询告警（统一查询标准）。
     *
     * [filter] 为 AND-only RSQL（经 [SecurityAlertRsqlFilterAdapter]
     * 白名单编译），[q] 为关键词；排序与默认序也由适配器决定。基线租户谓词在仓储层强制。
     */
    open fun pageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<SecurityAlertEntity> {
        val tenantId = RequestContext.getTenantId() ?: 0L
        val extra = listOfNotNull(
            SecurityAlertRsqlFilterAdapter.parse(filter),
            SecurityAlertRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return repository.pageByFilter(
            tenantId = tenantId,
            extraCondition = extra,
            orderBy = SecurityAlertRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        )
    }

    open fun stats(): Map<String, Int> {
        val tenantId = RequestContext.getTenantId() ?: 0L
        return repository.countByStatus(tenantId)
    }

    /**
     * 处置告警。
     * @param status open/investigating/resolved/ignored
     */
    @Transactional
    open fun handle(id: Long, status: String, handleNote: String?): SecurityAlertEntity {
        throwError(status !in setOf("open", "investigating", "resolved", "ignored"),
            ErrorCodeEnum.VALIDATION_ERROR, "处置状态非法: $status")
        getById(id) // ensure exists
        repository.handle(id, status, RequestContext.getUserId()?.toString(), handleNote)
        return getById(id)
    }

    // ============================ 便捷记录方法 ============================

    @Transactional
    open fun recordBruteForce(
        username: String, clientIp: String?, userAgent: String?,
        detail: String? = null, severity: String = "high",
        /** 显式租户覆盖：登录链路匿名无 RequestContext 上下文，由事件方判定归属（null=落全局哨兵） */
        tenantId: Long? = null
    ): SecurityAlertEntity = doRecord(
        alertType = "brute_force",
        severity = severity,
        tenantId = tenantId,
        username = username,
        clientIp = clientIp,
        userAgent = userAgent,
        detail = detail
    )

    @Transactional
    open fun recordAbnormalLocation(
        identityId: Long, username: String?, clientIp: String?,
        location: String?, userAgent: String?, detail: String? = null,
        /** 显式租户覆盖：登录链路匿名无 RequestContext 上下文，由事件方判定归属（null=落全局哨兵） */
        tenantId: Long? = null
    ): SecurityAlertEntity = doRecord(
        alertType = "abnormal_location",
        severity = "medium",
        identityId = identityId,
        tenantId = tenantId,
        username = username,
        clientIp = clientIp,
        location = location,
        userAgent = userAgent,
        detail = detail
    )

    @Transactional
    open fun recordIpBlacklistHit(
        clientIp: String?, userAgent: String?, username: String? = null, detail: String? = null,
        /** 显式租户覆盖：登录链路匿名无 RequestContext 上下文，由事件方判定归属（null=落全局哨兵） */
        tenantId: Long? = null
    ): SecurityAlertEntity = doRecord(
        alertType = "ip_blacklist_hit",
        severity = "medium",
        tenantId = tenantId,
        username = username,
        clientIp = clientIp,
        userAgent = userAgent,
        detail = detail
    )

    /**
     * 记录特权变更异常告警（privilege-anomaly P15）。
     *
     * 供 [net.uiam.audit.event.PrivilegeEscalationDetectionListener] 调用：
     * 自授权/高频授权/深夜授权三类确定性规则命中后落 `privilege_escalation` 告警。
     * [username] 为被变更主体的 username（targetId 兜底拼在 detail）。
     */
    @Transactional
    open fun recordPrivilegeEscalation(
        username: String?, detail: String?, severity: String = "medium",
        tenantId: Long? = null
    ): SecurityAlertEntity = doRecord(
        alertType = "privilege_escalation",
        severity = severity,
        tenantId = tenantId,
        username = username,
        detail = detail
    )

    /**
     * 记录账号异常告警（account-anomaly S3）。
     *
     * 供 [net.uiam.audit.event.AccountAnomalyDetectionListener] 调用：
     * MFA 因子移除/高频安全变更/深夜安全变更命中后落 `account_anomaly` 告警。
     */
    @Transactional
    open fun recordAccountAnomaly(
        username: String?, detail: String?, severity: String = "medium",
        tenantId: Long? = null
    ): SecurityAlertEntity = doRecord(
        alertType = "account_anomaly",
        severity = severity,
        tenantId = tenantId,
        username = username,
        detail = detail
    )

    /**
     * 记录危险权限组合告警（employee-risk-profiling P16）。
     *
     * 供 [net.uiam.audit.event.ToxicPermissionCombinationListener] 调用：
     * 成员权限集命中预置危险组合（如 删号+授权）时落 `toxic_permission_combination` 告警。
     */
    @Transactional
    open fun recordToxicPermissionCombination(
        identityId: Long?, username: String?, detail: String?, severity: String = "high",
        tenantId: Long? = null
    ): SecurityAlertEntity = doRecord(
        alertType = "toxic_permission_combination",
        severity = severity,
        identityId = identityId,
        tenantId = tenantId,
        username = username,
        detail = detail
    )

    private fun doRecord(
        alertType: String,
        severity: String,
        identityId: Long? = null,
        tenantId: Long? = null,
        username: String? = null,
        clientIp: String? = null,
        location: String? = null,
        userAgent: String? = null,
        detail: String? = null
    ): SecurityAlertEntity {
        val entity = SecurityAlertEntity(
            tenantId = tenantId ?: RequestContext.getTenantId() ?: 0L,
            spaceId = RequestContext.getSpaceId() ?: 0L,
            alertType = alertType,
            severity = severity,
            identityId = identityId,
            username = username,
            clientIp = clientIp,
            location = location,
            userAgent = userAgent,
            detail = detail,
            status = "open",
            occurredAt = OffsetDateTime.now()
        )
        repository.insert(entity)
        eventPublisher.publishEvent(
            SecurityAlertEvent(
                alertId = entity.id ?: 0L,
                alertUuid = entity.uuid ?: "",
                tenantId = entity.tenantId,
                spaceId = entity.spaceId,
                alertType = entity.alertType,
                severity = entity.severity,
                identityId = entity.identityId,
                username = entity.username,
                clientIp = entity.clientIp,
                occurredAt = entity.occurredAt
            )
        )
        return entity
    }
}
