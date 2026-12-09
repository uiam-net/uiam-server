package net.uiam.authn.service.impl

import net.uiam.authn.domain.entity.ApplicationKeyEntity
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IApplicationKeyInternalService
import net.uiam.authn.util.RsaKeyGenerator
import net.uiam.core.service.security.SecretEncryptionService
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.Instant

/**
 * 应用密钥内部服务实现（biz 层内部使用，操作 Entity）
 *
 * 职责：
 * - 密钥 CRUD 操作（数据库层面）
 * - 密钥对生成
 * - 密钥查询（Entity 级别）
 *
 * @author UIAM Team
 */
@Service
@Transactional(rollbackFor = [Exception::class])
open class ApplicationKeyInternalServiceImpl(
    private val applicationStore: ApplicationRepository,
    private val secretEncryptionService: SecretEncryptionService
) : IApplicationKeyInternalService {

    private val log = LoggerFactory.getLogger(ApplicationKeyInternalServiceImpl::class.java)

    override fun save(key: ApplicationKeyEntity): Boolean {
        return applicationStore.insertKey(key) > 0
    }

    override fun saveAll(keys: List<ApplicationKeyEntity>): Boolean {
        if (keys.isEmpty()) return true
        return keys.all { save(it) }
    }

    override fun deleteById(id: Long): Boolean {
        return applicationStore.softDeleteKey(id) > 0
    }

    override fun deleteAllByIds(ids: List<Long>): Boolean {
        if (ids.isEmpty()) return true
        return applicationStore.softDeleteKeysByIds(ids) >= 0
    }

    override fun findByAppIdAndKid(appId: Long, kid: String): ApplicationKeyEntity? {
        return applicationStore.findKeyByAppIdAndKid(appId, kid)
    }

    override fun generateInitialKey(appId: Long): ApplicationKeyEntity {
        val (privateKeyPem, publicKeyPem) = RsaKeyGenerator.generateKeyPair(2048)
        val kid = RsaKeyGenerator.generateKid(appId.toString())

        // 私钥 AES-256-GCM 密文落库（080：拖库不再等于拿到全部应用私钥）
        val privateKeyEncrypted = secretEncryptionService.encrypt(privateKeyPem)

        val now = Instant.now()
        val key = ApplicationKeyEntity(
            id = null,
            appId = appId,
            kid = kid,
            privateKeyEncrypted = privateKeyEncrypted,
            publicKey = publicKeyPem,
            algorithm = "RS256",
            useStatus = ApplicationKeyEntity.KeyStatus.ACTIVE.value,
            priority = 100,
            keyType = ApplicationKeyEntity.KeyType.AUTO.value,
            rotationEnabled = 1,
            rotationPeriodDays = 30,
            activatedAt = now,
            retiredAt = now.plus(java.time.Duration.ofDays(30)),
            expiredAt = null,
            createdAt = now,
            updatedAt = now,
            deletedAt = null
        )

        val saved = applicationStore.insertKey(key) > 0
        if (saved) {
            log.info("Generated initial key for application $appId: $kid")
        } else {
            log.error("Failed to generate initial key for application $appId")
        }

        return key
    }

    override fun findActiveKeyEntity(appId: Long): ApplicationKeyEntity? {
        return applicationStore.findActiveKey(appId)
    }
}
