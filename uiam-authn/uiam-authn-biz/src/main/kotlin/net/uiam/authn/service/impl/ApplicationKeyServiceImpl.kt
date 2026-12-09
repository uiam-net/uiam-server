package net.uiam.authn.service.impl

import net.uiam.authn.domain.entity.ApplicationKeyEntity
import net.uiam.authn.domain.resp.ApplicationKeyResp
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IApplicationKeyInternalService
import net.uiam.authn.service.IApplicationKeyService
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.Instant

@Service
@Transactional(rollbackFor = [Exception::class])
open class ApplicationKeyServiceImpl(
    private val applicationStore: ApplicationRepository,
    private val internalService: IApplicationKeyInternalService
) : IApplicationKeyService {
    private val log = LoggerFactory.getLogger(ApplicationKeyServiceImpl::class.java)

    override fun findActiveKey(appId: Long): ApplicationKeyResp? {
        val entity = applicationStore.findActiveKey(appId)
        return entity?.let { toResp(it) }
    }

    override fun ensureActiveKey(appId: Long): ApplicationKeyResp? {
        findActiveKey(appId)?.let { return it }
        return try {
            internalService.generateInitialKey(appId)
            findActiveKey(appId)
        } catch (ex: Exception) {
            log.warn("ensureActiveKey failed for appId={}: {}", appId, ex.message)
            findActiveKey(appId)
        }
    }

    override fun findVisibleKeys(appId: Long): List<ApplicationKeyResp> {
        val entities = applicationStore.findVisibleKeys(appId)
        return entities.map { toResp(it) }
    }

    override fun findObsoleteKeys(appId: Long, now: Instant): List<ApplicationKeyResp> {
        val entities = applicationStore.findObsoleteKeys(appId, now)
        return entities.map { toResp(it) }
    }

    private fun toResp(entity: ApplicationKeyEntity): ApplicationKeyResp {
        return ApplicationKeyResp(
            id = entity.uuid,
            internalId = entity.id,
            internalAppId = entity.appId,
            kid = entity.kid,
            publicKey = entity.publicKey,
            algorithm = entity.algorithm,
            useStatus = entity.useStatus,
            priority = entity.priority,
            keyType = entity.keyType,
            rotationEnabled = entity.rotationEnabled == 1,
            rotationPeriodDays = entity.rotationPeriodDays,
            activatedAt = entity.activatedAt,
            retiredAt = entity.retiredAt,
            createdAt = entity.createdAt,
            updatedAt = entity.updatedAt
        )
    }
}
