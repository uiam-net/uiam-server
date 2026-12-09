package net.uiam.core.service.impl.user

import org.jooq.Condition
import org.jooq.SortField
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.SpaceStatusEnum
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.domain.query.SpaceQuery
import net.uiam.core.domain.req.SpaceCreateReq
import net.uiam.core.domain.req.SpaceUpdateReq
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.space.ISpaceQuotaService
import net.uiam.core.service.user.ISpaceService
import net.uiam.core.statemachine.SpaceStateMachine
import java.time.LocalDateTime

@Service
class SpaceServiceImpl(
    private val spaceRepository: SpaceRepository,
    private val tenantRepository: TenantRepository,
    private val spaceQuotaService: ISpaceQuotaService,
    private val stateMachine: SpaceStateMachine
) : ISpaceService {

    override fun getSpacesByUser(tenantId: Long, userId: Long): List<SpaceResp> {
        return spaceRepository.listSpacesByTenant(tenantId).map(::toResp)
    }

    override fun getByCode(tenantId: Long, code: String): SpaceResp? {
        return spaceRepository.findSpaceByCode(tenantId, code)?.let(::toResp)
    }

    @Transactional
    override fun createSpace(request: SpaceCreateReq): SpaceResp {
        val tenantId = RequestContext.requireTenantId()
        if (!spaceQuotaService.canCreateSpace(tenantId)) {
            throwError(ErrorCodeEnum.QUOTA_EXCEEDED, "空间数量已达上限")
        }
        if (getByCode(tenantId, request.code) != null) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "空间代码已存在: ${request.code}")
        }

        val entity = SpaceEntity(
            tenantId = tenantId,
            code = request.code,
            name = request.name,
            type = "project",
            protection = request.protection,
            tier = request.tier,
            description = request.description,
            status = 1,
            mode = request.mode.lowercase(),
            enableOrganization = false,
            enablePermission = true,
            enableSelfRegistration = false,
            enableSocialLogin = false,
            passkeyEnabled = false,
            passwordMinLength = 8,
            passwordMaxLength = 128,
            passwordRequireUppercase = true,
            passwordRequireLowercase = true,
            passwordRequireDigit = true,
            passwordRequireSpecial = false,
            passwordBcryptStrength = 10,
            passwordHistoryCount = 5,
            passwordExpireDays = 0,
            passwordExpireReminderDays = 7,
            passwordForbidUsername = true,
            passwordForbidCommon = true,
            isSuspended = false,
            createdAt = LocalDateTime.now(),
            updatedAt = LocalDateTime.now()
        )
        spaceRepository.insertSpace(entity)
        return toResp(entity)
    }

    @Transactional
    override fun updateSpace(id: Long, request: SpaceUpdateReq): SpaceResp {
        val entity = requireActiveSpace(id)
        request.name?.let { entity.name = it }
        request.description?.let { entity.description = it }
        entity.updatedAt = LocalDateTime.now()
        spaceRepository.updateSpace(entity)
        return toResp(entity)
    }

    @Transactional
    override fun deleteSpace(id: Long) {
        val entity = requireSpace(id)
        entity.deletedAt = LocalDateTime.now()
        entity.updatedAt = entity.deletedAt
        spaceRepository.updateSpace(entity)
    }

    override fun validateExists(id: Long) {
        requireActiveSpace(id)
    }

    override fun getByUuid(uuid: String): SpaceResp? {
        return findSpaceByUuid(uuid)?.let(::toResp)
    }

    override fun getById(id: Long): SpaceResp? {
        return spaceRepository.findSpaceById(id)?.let(::toResp)
    }

    /**
     * 空间列表（统一查询标准入口）。
     *
     * 基线谓词（tenant + 软删）在仓储层强制追加，[extraCondition] 为
     * SpaceRsqlFilterAdapter 编译产物；排序经 [SortField] 白名单映射传入。
     */
    fun pageListByFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<SpaceResp> {
        val page = spaceRepository.pageSpacesByFilter(tenantId, extraCondition, orderBy, pageNum, pageSize)
        return PageResult.of(page.data.map(::toResp), page.pagination.total, page.pagination.page, page.pagination.size)
    }

    @Transactional
    override fun updateStatus(id: Long, isSuspended: Boolean) {
        val entity = requireActiveSpace(id)
        entity.isSuspended = isSuspended
        entity.status = if (isSuspended) 0 else 1
        entity.updatedAt = LocalDateTime.now()
        spaceRepository.updateSpace(entity)
    }

    override fun getStatistics(tenantId: Long): Map<String, Any> {
        val total = spaceRepository.countSpacesByTenant(tenantId)
        val active = spaceRepository.countSpacesByTenantAndStatus(tenantId, 1) - spaceRepository.countSuspendedSpacesByTenant(tenantId)
        val suspended = spaceRepository.countSuspendedSpacesByTenant(tenantId)
        val eiamCount = spaceRepository.countSpacesByMode(tenantId, "eiam")
        val ciamCount = spaceRepository.countSpacesByMode(tenantId, "ciam")

        return mapOf(
            "total" to total,
            "active" to active,
            "suspended" to suspended,
            "eiamCount" to eiamCount,
            "ciamCount" to ciamCount,
            "modeDistribution" to mapOf(
                "EIAM" to eiamCount,
                "CIAM" to ciamCount
            )
        )
    }

    override fun countByTenantId(tenantId: Long): Int {
        return spaceRepository.countSpacesByTenant(tenantId)
    }

    @Transactional
    override fun batchCreateSpaces(requests: List<SpaceCreateReq>): List<SpaceResp> {
        val tenantId = RequestContext.requireTenantId()
        val currentCount = countByTenantId(tenantId)
        val maxSpaces = spaceQuotaService.getMaxSpaces(tenantId)
        if (maxSpaces != -1 && currentCount + requests.size > maxSpaces) {
            throwError(ErrorCodeEnum.QUOTA_EXCEEDED, "批量创建将超出空间配额上限（当前: $currentCount, 上限: $maxSpaces, 请求: ${requests.size}）")
        }

        return requests.map { request ->
            if (getByCode(tenantId, request.code) != null) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "空间代码已存在: ${request.code}")
            }
            val entity = SpaceEntity(
                tenantId = tenantId,
                code = request.code,
                name = request.name,
                type = "project",
                protection = request.protection,
                tier = request.tier,
                description = request.description,
                status = 1,
                mode = request.mode.lowercase(),
                enableOrganization = false,
                enablePermission = true,
                enableSelfRegistration = false,
                enableSocialLogin = false,
                passkeyEnabled = false,
                passwordMinLength = 8,
                passwordMaxLength = 128,
                passwordRequireUppercase = true,
                passwordRequireLowercase = true,
                passwordRequireDigit = true,
                passwordRequireSpecial = false,
                passwordBcryptStrength = 10,
                passwordHistoryCount = 5,
                passwordExpireDays = 0,
                passwordExpireReminderDays = 7,
                passwordForbidUsername = true,
                passwordForbidCommon = true,
                isSuspended = false,
                createdAt = LocalDateTime.now(),
                updatedAt = LocalDateTime.now()
            )
            spaceRepository.insertSpace(entity)
            toResp(entity)
        }
    }

    @Transactional
    override fun batchDeleteSpaces(ids: List<Long>) {
        ids.forEach { id ->
            spaceRepository.findSpaceById(id)?.let { entity ->
                entity.deletedAt = LocalDateTime.now()
                entity.updatedAt = entity.deletedAt
                spaceRepository.updateSpace(entity)
            }
        }
    }

    @Transactional
    override fun softDeleteSpace(id: Long) {
        val entity = requireSpace(id)
        if (entity.deletedAt != null) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "空间已处于软删除状态")
        }
        entity.deletedAt = LocalDateTime.now()
        entity.updatedAt = entity.deletedAt
        spaceRepository.updateSpace(entity)
    }

    @Transactional
    override fun restoreSpace(id: Long) {
        val entity = requireSpace(id)
        if (entity.deletedAt == null) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "空间未处于软删除状态")
        }
        entity.deletedAt = null
        entity.updatedAt = LocalDateTime.now()
        spaceRepository.updateSpace(entity)
    }

    @Transactional
    override fun transitionSpace(id: Long, targetStatus: String): SpaceResp {
        val entity = requireActiveSpace(id)
        val currentStatus = mapEntityStatusToEnum(entity)
        val targetStatusEnum = parseStatusEnum(targetStatus)
        if (!stateMachine.canTransitionTo(currentStatus, targetStatusEnum)) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, stateMachine.getTransitionErrorMessage(currentStatus, targetStatusEnum))
        }

        entity.status = mapEnumToEntityStatus(targetStatusEnum)
        entity.isSuspended = targetStatusEnum == SpaceStatusEnum.SUSPENDED
        entity.updatedAt = LocalDateTime.now()
        spaceRepository.updateSpace(entity)
        return toResp(entity)
    }

    override fun canTransition(id: Long, targetStatus: String): Boolean {
        val entity = requireSpace(id)
        return stateMachine.canTransitionTo(mapEntityStatusToEnum(entity), parseStatusEnum(targetStatus))
    }

    override fun getSpaceStatus(id: Long): String {
        return mapEntityStatusToEnum(requireSpace(id)).name
    }

    override fun searchSpaces(tenantId: Long, query: SpaceQuery): PageResult<SpaceResp> {
        val page = spaceRepository.searchSpaces(tenantId, query)
        return PageResult.of(page.data.map(::toResp), page.pagination.total, page.pagination.page, page.pagination.size)
    }

    override fun listByType(tenantId: Long, type: String): List<SpaceResp> {
        return spaceRepository.listSpacesByType(tenantId, type).map(::toResp)
    }

    override fun listByStatus(tenantId: Long, status: String): List<SpaceResp> {
        return spaceRepository.listSpacesByStatus(tenantId, status).map(::toResp)
    }

    private fun requireSpace(id: Long): SpaceEntity {
        return spaceRepository.findSpaceById(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "空间不存在: $id")
    }

    private fun requireActiveSpace(id: Long): SpaceEntity {
        val entity = requireSpace(id)
        if (entity.deletedAt != null) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "空间已删除")
        }
        return entity
    }

    private fun findSpaceByUuid(uuid: String): SpaceEntity? {
        if (uuid.isBlank()) {
            return null
        }
        return spaceRepository.findSpaceByUuid(uuid)
    }

    private fun mapEntityStatusToEnum(entity: SpaceEntity): SpaceStatusEnum {
        return when {
            entity.isSuspended == true -> SpaceStatusEnum.SUSPENDED
            entity.status == 0 -> SpaceStatusEnum.DISABLED
            else -> SpaceStatusEnum.ACTIVE
        }
    }

    private fun mapEnumToEntityStatus(status: SpaceStatusEnum): Int {
        return when (status) {
            SpaceStatusEnum.ACTIVE -> 1
            SpaceStatusEnum.SUSPENDED -> 0
            SpaceStatusEnum.DISABLED -> 0
        }
    }

    private fun parseStatusEnum(status: String): SpaceStatusEnum {
        return try {
            SpaceStatusEnum.valueOf(status.uppercase())
        } catch (e: IllegalArgumentException) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间状态: $status")
        }
    }

    private fun toResp(entity: SpaceEntity): SpaceResp {
        val tenantUuid = entity.tenantId?.let { tenantRepository.findTenantById(it)?.uuid }
        return SpaceResp(
            id = entity.uuid ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "空间UUID为空"),
            internalId = entity.id,
            code = entity.code ?: "",
            name = entity.name ?: "",
            tenantId = tenantUuid,
            internalTenantId = entity.tenantId,
            description = entity.description,
            status = entity.status ?: 1,
            createdAt = entity.createdAt?.toString() ?: "",
            updatedAt = entity.updatedAt?.toString() ?: "",
            type = entity.type ?: "project",
            mode = entity.mode?.lowercase() ?: "eiam",
            protection = entity.protection,
            tier = entity.tier,
            userCount = 0,
            appCount = 0,
            passkeyEnabled = entity.passkeyEnabled,
            passkeyRpId = entity.passkeyRpId,
            passkeyRpName = entity.passkeyRpName,
            passkeyRpOrigin = entity.passkeyRpOrigin,
            passkeyTimeout = entity.passkeyTimeout,
            passkeyUserVerification = entity.passkeyUserVerification,
            passkeyAttestation = entity.passkeyAttestation
        )
    }
}
