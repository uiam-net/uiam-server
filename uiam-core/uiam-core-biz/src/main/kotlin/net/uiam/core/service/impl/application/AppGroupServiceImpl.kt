package net.uiam.core.service.impl.application

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.AppGroupCreateReq
import net.uiam.core.domain.req.AppGroupUpdateReq
import net.uiam.core.domain.resp.AppGroupResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.AppGroupRepository
import net.uiam.core.service.application.IAppGroupService
import java.time.OffsetDateTime

@Service
open class AppGroupServiceImpl(
    private val appGroupRepository: AppGroupRepository,
) : IAppGroupService {

    override fun getByUuid(uuid: String): AppGroupResp? =
        appGroupRepository.findByUuid(uuid)?.toResp()

    @Transactional
    override fun create(tenantId: Long, req: AppGroupCreateReq): AppGroupResp {
        val entity = net.uiam.core.domain.entity.AppGroupEntity(
            tenantId = tenantId,
            name = req.name,
            code = req.code,
            description = req.description,
            status = 1,
            createdAt = OffsetDateTime.now(),
            updatedAt = OffsetDateTime.now(),
        )
        appGroupRepository.insert(entity)
        return entity.toResp()
    }

    @Transactional
    override fun update(uuid: String, req: AppGroupUpdateReq): AppGroupResp {
        val entity = appGroupRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "应用分组不存在: $uuid")
        req.name?.let { entity.name = it }
        req.description?.let { entity.description = it }
        req.status?.let { entity.status = it }
        entity.updatedAt = OffsetDateTime.now()
        appGroupRepository.update(entity)
        return entity.toResp()
    }

    @Transactional
    override fun delete(uuid: String) {
        val entity = appGroupRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "应用分组不存在: $uuid")
        appGroupRepository.softDelete(entity.id!!, entity.updatedBy)
    }

    private fun net.uiam.core.domain.entity.AppGroupEntity.toResp() = AppGroupResp(
        id = this.uuid, internalId = this.id,
        name = this.name, code = this.code, description = this.description,
        status = this.status, createdAt = this.createdAt, updatedAt = this.updatedAt,
    )
}
