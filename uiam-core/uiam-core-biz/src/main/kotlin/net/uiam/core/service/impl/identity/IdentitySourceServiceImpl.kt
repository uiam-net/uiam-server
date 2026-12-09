package net.uiam.core.service.impl.identity

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.IdentitySourceCreateReq
import net.uiam.core.domain.req.IdentitySourceUpdateReq
import net.uiam.core.domain.resp.IdentitySourceResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.service.identity.IIdentitySourceService
import java.time.OffsetDateTime

@Service
open class IdentitySourceServiceImpl(
    private val identitySourceRepository: IdentitySourceRepository,
) : IIdentitySourceService {

    override fun getByUuid(uuid: String): IdentitySourceResp? {
        return identitySourceRepository.findByUuid(uuid)?.toResp()
    }

    @Transactional
    override fun create(tenantId: Long, req: IdentitySourceCreateReq): IdentitySourceResp {
        // 检查 code 唯一性
        req.code?.let { code ->
            if (identitySourceRepository.findByCode(tenantId, code) != null) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "身份源编码已存在: $code")
            }
        }

        val entity = net.uiam.core.domain.entity.IdentitySourceEntity(
            tenantId = tenantId,
            name = req.name,
            code = req.code,
            type = req.type,
            status = 1,
            config = req.config,
            createdAt = OffsetDateTime.now(),
            updatedAt = OffsetDateTime.now(),
        )
        identitySourceRepository.insert(entity)
        return entity.toResp()
    }

    @Transactional
    override fun update(uuid: String, req: IdentitySourceUpdateReq): IdentitySourceResp {
        val entity = identitySourceRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "身份源不存在: $uuid")

        req.name?.let { entity.name = it }
        req.config?.let { entity.config = it }
        req.status?.let { entity.status = it }
        req.syncEnabled?.let { entity.syncEnabled = it }
        entity.updatedAt = OffsetDateTime.now()

        identitySourceRepository.update(entity)
        return entity.toResp()
    }

    @Transactional
    override fun delete(uuid: String) {
        val entity = identitySourceRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "身份源不存在: $uuid")
        identitySourceRepository.softDelete(entity.id!!, entity.updatedBy)
    }

    private fun net.uiam.core.domain.entity.IdentitySourceEntity.toResp(): IdentitySourceResp {
        return IdentitySourceResp(
            id = this.uuid,
            internalId = this.id,
            name = this.name,
            type = this.type,
            code = this.code,
            status = this.status,
            config = this.config,
            syncEnabled = this.syncEnabled,
            lastSyncedAt = this.lastSyncedAt,
            createdAt = this.createdAt,
            updatedAt = this.updatedAt,
        )
    }
}
