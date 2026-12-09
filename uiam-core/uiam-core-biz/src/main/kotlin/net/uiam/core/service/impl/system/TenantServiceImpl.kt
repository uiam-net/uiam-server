package net.uiam.core.service.impl.system

import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.TenantStatusEnum
import net.uiam.core.domain.event.TenantCreatedEvent
import net.uiam.core.domain.event.TenantStatusChangedEvent
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import net.uiam.core.domain.query.TenantQuery
import net.uiam.core.domain.req.TenantBatchDeleteReq
import net.uiam.core.domain.resp.BatchResultResp
import net.uiam.core.domain.req.TenantCreateReq
import net.uiam.core.domain.req.TenantQuotaAdjustReq
import net.uiam.core.domain.req.TenantRenewReq
import net.uiam.core.domain.req.TenantStatusBatchUpdateReq
import net.uiam.core.domain.req.TenantStatusTransitionReq
import net.uiam.core.domain.req.TenantUpdateReq
import net.uiam.core.domain.resp.TenantQuotaResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.domain.resp.TenantStatisticsResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.system.ITenantService
import java.time.OffsetDateTime
import net.uiam.core.domain.entity.toResp

@Service
open class TenantServiceImpl(
    private val tenantRepository: TenantRepository,
    private val membershipRepository: MembershipRepository,
    private val spaceRepository: SpaceRepository,
    private val eventPublisher: ApplicationEventPublisher
) : ITenantService, ITenantBaseService {

    private val logger = LoggerFactory.getLogger(TenantServiceImpl::class.java)

    override fun pageTenants(pageNum: Long, pageSize: Long, keyword: String?): PageResult<TenantResp> {
        val page = tenantRepository.pageTenants(pageNum, pageSize, keyword)
        return page.map(TenantEntity::toResp)
    }

    override fun getTenantById(id: Long): TenantResp? {
        return tenantRepository.findTenantById(id)?.toResp()
    }

    override fun getTenantByUuid(uuid: String): TenantResp? {
        return tenantRepository.findTenantByUuid(uuid)?.toResp()
    }

    override fun getByTenantId(tenantId: Long): TenantResp? {
        return getTenantById(tenantId)
    }

    @Transactional
    override fun createTenant(request: TenantCreateReq): TenantResp {
        val code = request.code.ifBlank {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户代码不能为空")
        }
        if (getTenantByCode(code) != null) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户代码已存在: $code")
        }

        val now = OffsetDateTime.now()
        val entity = TenantEntity(
            code = code,
            name = request.name,
            status = request.status,
            type = request.type,
            expireTime = request.expireTime,
            quotaUsers = request.quotaUsers,
            quotaSpaces = request.quotaSpaces,
            createdAt = now,
            updatedAt = now
        )

        tenantRepository.insertTenant(entity)
        val tenantId = entity.id ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "创建失败")

        eventPublisher.publishEvent(
            TenantCreatedEvent(
                tenantId = tenantId,
                tenantCode = entity.code,
                adminIdentityId = null,
                defaultSpaceId = null
            )
        )

        logger.info("租户创建成功: tenantId={}, 已发布 TenantCreatedEvent", tenantId)
        return entity.toResp()
    }

    @Transactional
    override fun updateTenant(id: Long, request: TenantUpdateReq): TenantResp {
        val entity = requireTenant(id)
        val fromStatus = entity.status
        request.name?.let { entity.name = it }
        request.status?.let { entity.status = it }
        request.expireTime?.let { entity.expireTime = it }
        request.quotaUsers?.let { entity.quotaUsers = it }
        request.quotaSpaces?.let { entity.quotaSpaces = it }
        entity.updatedAt = OffsetDateTime.now()
        tenantRepository.updateTenant(entity)
        // 状态变更单独走 updateTenantStatus 路径发事件，这里若 status 有变化也补发
        val newStatus = request.status
        if (newStatus != null && newStatus != fromStatus) {
            eventPublisher.publishEvent(
                TenantStatusChangedEvent(
                    tenantId = id,
                    tenantCode = entity.code,
                    tenantName = entity.name,
                    fromStatus = fromStatus,
                    toStatus = newStatus
                )
            )
        }
        return entity.toResp()
    }

    @Transactional
    override fun deleteTenant(id: Long) {
        validateExists(id)
        tenantRepository.deleteTenantById(id)
    }

    @Transactional
    override fun updateTenantStatus(id: Long, status: Int) {
        val entity = requireTenant(id)
        val fromStatus = entity.status
        if (fromStatus == status) {
            // 状态未变化，直接返回不发事件
            return
        }
        entity.status = status
        entity.updatedAt = OffsetDateTime.now()
        tenantRepository.updateTenant(entity)
        eventPublisher.publishEvent(
            TenantStatusChangedEvent(
                tenantId = id,
                tenantCode = entity.code,
                tenantName = entity.name,
                fromStatus = fromStatus,
                toStatus = status
            )
        )
    }

    override fun getGlobalStats(): Map<String, Any> {
        val total = tenantRepository.countTenants()
        val active = tenantRepository.countTenantsByStatus(1)
        val suspended = tenantRepository.countTenantsByStatus(0)
        val expired = tenantRepository.searchTenants(TenantQuery(isExpired = true, pageNum = 1, pageSize = 0)).pagination.total
        return mapOf(
            "total" to total,
            "active" to active,
            "suspended" to suspended,
            "expired" to expired
        )
    }

    override fun getTenantQuota(tenantId: Long): TenantQuotaResp {
        val tenant = requireTenant(tenantId)
        val currentUsers = membershipRepository.countActiveMembershipsByTenant(tenantId)
        val currentSpaces = spaceRepository.countSpacesByTenant(tenantId)
        val remainingUsers = calculateRemaining(tenant.quotaUsers, currentUsers)
        val remainingSpaces = calculateRemaining(tenant.quotaSpaces, currentSpaces)
        val usagePercentage = calculateUsagePercentage(tenant.quotaUsers, currentUsers, tenant.quotaSpaces, currentSpaces)

        return TenantQuotaResp(
            tenantId = tenant.uuid,
            tenantCode = tenant.code,
            tenantName = tenant.name,
            quotaUsers = tenant.quotaUsers,
            currentUsers = currentUsers,
            remainingUsers = remainingUsers,
            canAddUsers = tenant.quotaUsers < 0 || currentUsers < tenant.quotaUsers,
            quotaSpaces = tenant.quotaSpaces,
            currentSpaces = currentSpaces,
            remainingSpaces = remainingSpaces,
            canAddSpaces = tenant.quotaSpaces < 0 || currentSpaces < tenant.quotaSpaces,
            quotaUsagePercentage = usagePercentage
        )
    }

    @Transactional
    override fun adjustQuota(tenantId: Long, request: TenantQuotaAdjustReq): TenantResp {
        val entity = requireTenant(tenantId)
        request.quotaUsers?.let { entity.quotaUsers = it }
        request.quotaSpaces?.let { entity.quotaSpaces = it }
        entity.updatedAt = OffsetDateTime.now()
        tenantRepository.updateTenant(entity)
        return entity.toResp()
    }

    @Transactional
    override fun renewTenant(tenantId: Long, request: TenantRenewReq): TenantResp {
        val entity = requireTenant(tenantId)
        val baseTime = entity.expireTime ?: OffsetDateTime.now()
        entity.expireTime = baseTime.plusDays(request.days.toLong())
        entity.updatedAt = OffsetDateTime.now()
        tenantRepository.updateTenant(entity)
        return entity.toResp()
    }

    override fun isTenantExpired(tenantId: Long): Boolean {
        val tenant = tenantRepository.findTenantById(tenantId) ?: return true
        val expireTime = tenant.expireTime ?: return false
        return expireTime.isBefore(OffsetDateTime.now())
    }

    override fun getTenantByCode(code: String): TenantResp? {
        return tenantRepository.findTenantByCode(code)?.toResp()
    }

    @Transactional
    override fun softDeleteTenant(id: Long, operatorId: String?) {
        val entity = requireTenant(id)
        entity.deletedAt = OffsetDateTime.now()
        entity.deletedBy = operatorId
        entity.updatedAt = entity.deletedAt
        tenantRepository.updateTenant(entity)
    }

    @Transactional
    override fun restoreTenant(id: Long, operatorId: String?) {
        val entity = requireTenant(id)
        entity.deletedAt = null
        entity.deletedBy = null
        entity.updatedAt = OffsetDateTime.now()
        tenantRepository.updateTenant(entity)
    }

    @Transactional
    override fun batchDeleteTenants(request: TenantBatchDeleteReq): BatchResultResp {
        val succeeded = mutableListOf<Any>()
        val failed = mutableListOf<BatchResultResp.Failure>()
        request.uuids.forEachIndexed { index, uuid ->
            val id = resolveTenantInternalId(uuid)
            if (id == null) {
                failed.add(BatchResultResp.Failure(index, ErrorCodeEnum.TENANT_NOT_FOUND.code, "租户不存在: $uuid"))
            } else {
                deleteTenant(id)
                succeeded.add(uuid)
            }
        }
        return BatchResultResp(succeeded, failed)
    }

    @Transactional
    override fun batchUpdateTenantStatus(request: TenantStatusBatchUpdateReq): BatchResultResp {
        val succeeded = mutableListOf<Any>()
        val failed = mutableListOf<BatchResultResp.Failure>()
        request.items.forEachIndexed { index, item ->
            val id = resolveTenantInternalId(item.uuid)
            if (id == null) {
                failed.add(BatchResultResp.Failure(index, ErrorCodeEnum.TENANT_NOT_FOUND.code, "租户不存在: ${item.uuid}"))
            } else {
                updateTenantStatus(id, item.status)
                succeeded.add(item.uuid)
            }
        }
        return BatchResultResp(succeeded, failed)
    }

    override fun canTransitionTo(id: Long, targetStatus: TenantStatusEnum): Boolean {
        val tenant = tenantRepository.findTenantById(id) ?: return false
        return when (tenant.status) {
            1, 0 -> true
            else -> false
        }
    }

    @Transactional
    override fun transitionTo(id: Long, request: TenantStatusTransitionReq, operatorId: String?) {
        val entity = requireTenant(id)
        val fromStatus = entity.status
        when (request.targetStatus) {
            TenantStatusEnum.ACTIVE -> entity.status = 1
            TenantStatusEnum.SUSPENDED -> entity.status = 0
            TenantStatusEnum.EXPIRED -> {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法手动设置为过期状态")
            }
        }
        entity.updatedAt = OffsetDateTime.now()
        tenantRepository.updateTenant(entity)
        if (fromStatus != entity.status) {
            eventPublisher.publishEvent(
                TenantStatusChangedEvent(
                    tenantId = id,
                    tenantCode = entity.code,
                    tenantName = entity.name,
                    fromStatus = fromStatus,
                    toStatus = entity.status
                )
            )
        }
    }

    override fun getTenantStatus(id: Long): TenantStatusEnum? {
        val tenant = tenantRepository.findTenantById(id) ?: return null
        return when (tenant.status) {
            1 -> TenantStatusEnum.ACTIVE
            0 -> TenantStatusEnum.SUSPENDED
            else -> null
        }
    }

    override fun searchTenants(query: TenantQuery): PageResult<TenantResp> {
        return tenantRepository.searchTenants(query).map(TenantEntity::toResp)
    }

    override fun listTenantsByStatus(status: TenantStatusEnum): List<TenantResp> {
        return when (status) {
            TenantStatusEnum.ACTIVE -> tenantRepository.listTenantsByStatus(1).map(TenantEntity::toResp)
            TenantStatusEnum.SUSPENDED -> tenantRepository.listTenantsByStatus(0).map(TenantEntity::toResp)
            TenantStatusEnum.EXPIRED -> searchTenants(TenantQuery(isExpired = true, pageNum = 1, pageSize = 0)).data
        }
    }

    override fun getTenantStatistics(): TenantStatisticsResp {
        val total = tenantRepository.countTenants()
        val active = tenantRepository.countTenantsByStatus(1)
        val suspended = tenantRepository.countTenantsByStatus(0)
        val expired = tenantRepository.searchTenants(TenantQuery(isExpired = true, pageNum = 1, pageSize = 0)).pagination.total
        val now = OffsetDateTime.now()
        val expiringIn30Days = tenantRepository.countTenantsExpiringBetween(now, now.plusDays(30))

        return TenantStatisticsResp(
            total = total,
            active = active,
            suspended = suspended,
            expired = expired,
            expiringIn30Days = expiringIn30Days,
            statusDistribution = mapOf(
                "active" to active,
                "suspended" to suspended,
                "expired" to expired
            )
        )
    }

    override fun getByCode(code: String): TenantResp? {
        return getTenantByCode(code)
    }

    override fun getById(id: Long): TenantResp? {
        return getTenantById(id)
    }

    override fun getByUuid(uuid: String): TenantResp? {
        return getTenantByUuid(uuid)
    }

    override fun createTenant(tenant: TenantResp): TenantResp {
        val request = TenantCreateReq(
            code = tenant.code ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户代码不能为空"),
            name = tenant.name ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户名称不能为空"),
            status = tenant.status ?: 1,
            type = tenant.type ?: "ENTERPRISE",
            expireTime = tenant.expireTime?.atOffset(OffsetDateTime.now().offset),
            quotaUsers = tenant.quotaUsers,
            quotaSpaces = tenant.quotaSpaces
        )
        return createTenant(request)
    }

    override fun updateTenant(tenant: TenantResp): TenantResp {
        val id = resolveTenantInternalId(tenant)
        val request = TenantUpdateReq(
            name = tenant.name,
            status = tenant.status,
            expireTime = tenant.expireTime?.atOffset(OffsetDateTime.now().offset),
            quotaUsers = tenant.quotaUsers,
            quotaSpaces = tenant.quotaSpaces
        )
        return updateTenant(id, request)
    }

    override fun pageList(pageNum: Int, pageSize: Int): PageResult<TenantResp> {
        return pageTenants(pageNum.toLong(), pageSize.toLong(), null)
    }

    override fun batchCreate(tenants: List<TenantResp>): List<TenantResp> {
        return tenants.map(::createTenant)
    }

    override fun batchDelete(ids: List<Long>) {
        ids.forEach(::deleteTenant)
    }

    override fun batchUpdateStatus(ids: List<Long>, status: Int) {
        ids.forEach { updateTenantStatus(it, status) }
    }

    override fun softDelete(id: Long, operatorId: Long?) {
        softDeleteTenant(id, operatorId?.toString())
    }

    override fun batchSoftDelete(ids: List<Long>, operatorId: Long?) {
        ids.forEach { softDeleteTenant(it, operatorId?.toString()) }
    }

    override fun restore(id: Long, operatorId: Long?) {
        restoreTenant(id, operatorId?.toString())
    }

    override fun batchRestore(ids: List<Long>, operatorId: Long?) {
        ids.forEach { restoreTenant(it, operatorId?.toString()) }
    }

    override fun validate(tenant: TenantResp) {
        if (tenant.name.isNullOrBlank()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户名称不能为空")
        }
    }

    override fun validateForCreate(tenant: TenantResp) {
        validate(tenant)
        if (tenant.code.isNullOrBlank()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户代码不能为空")
        }
    }

    override fun validateForUpdate(tenant: TenantResp) {
        validate(tenant)
        if (tenant.internalId == null && tenant.id.isNullOrBlank()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户ID不能为空")
        }
    }

    override fun transitionTo(id: Long, targetStatus: TenantStatusEnum, operatorId: Long?) {
        transitionTo(id, TenantStatusTransitionReq(targetStatus = targetStatus), operatorId?.toString())
    }

    override fun updateStatus(id: Long, status: Int) {
        updateTenantStatus(id, status)
    }

    override fun isExpired(tenantId: Long): Boolean {
        return isTenantExpired(tenantId)
    }

    override fun getStatus(id: Long): TenantStatusEnum? {
        return getTenantStatus(id)
    }

    override fun search(query: TenantQuery): PageResult<TenantResp> {
        return searchTenants(query)
    }

    override fun listByTag(tag: String): List<TenantResp> {
        throwError(ErrorCodeEnum.NOT_IMPLEMENTED, "标签功能尚未实现")
    }

    override fun listByTags(tags: List<String>): List<TenantResp> {
        throwError(ErrorCodeEnum.NOT_IMPLEMENTED, "标签功能尚未实现")
    }

    override fun listByStatus(status: TenantStatusEnum): List<TenantResp> {
        return listTenantsByStatus(status)
    }

    override fun getStatistics(): TenantStatisticsResp {
        return getTenantStatistics()
    }

    override fun validateExists(tenantId: Long) {
        requireTenant(tenantId)
    }

    private fun requireTenant(id: Long): TenantEntity {
        return tenantRepository.findTenantById(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "租户不存在: $id")
    }

    private fun resolveTenantInternalId(uuid: String): Long? {
        return if (uuid.isBlank()) {
            null
        } else {
            tenantRepository.findTenantByUuid(uuid)?.id
        }
    }

    private fun resolveTenantInternalId(tenant: TenantResp): Long {
        tenant.internalId?.let { return it }
        tenant.id?.let { uuid ->
            return resolveTenantInternalId(uuid)
                ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "租户不存在: $uuid")
        }
        throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户ID不能为空")
    }

    private fun calculateRemaining(quota: Int, current: Int): Int {
        return if (quota < 0) quota else quota - current
    }

    private fun calculateUsagePercentage(userQuota: Int, currentUsers: Int, spaceQuota: Int, currentSpaces: Int): Double {
        val userUsage = if (userQuota > 0) currentUsers.toDouble() / userQuota.toDouble() else 0.0
        val spaceUsage = if (spaceQuota > 0) currentSpaces.toDouble() / spaceQuota.toDouble() else 0.0
        return maxOf(userUsage, spaceUsage) * 100
    }
}
