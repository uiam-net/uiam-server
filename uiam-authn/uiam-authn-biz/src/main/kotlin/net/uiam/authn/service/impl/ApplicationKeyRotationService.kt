package net.uiam.authn.service.impl

import net.uiam.authn.domain.entity.ApplicationKeyEntity
import net.uiam.authn.event.ApplicationJwksCacheEvictEvent
import net.uiam.authn.service.IApplicationKeyInternalService
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.IApplicationService
import net.uiam.authn.util.RsaKeyGenerator
import net.uiam.core.service.security.SecretEncryptionService
import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.security.Signature
import java.time.Instant

/**
 * 应用签名密钥轮换服务。
 *
 * 088 修复（2026-09-02）：此前 rotateKey 写入 "TODO" 占位 PEM——cron 每日 02:00
 * 触发后会把唯一 ACTIVE key 替换为不可解析密钥，全局 JWT 签发/验签当场中断
 * （部署 23 天后的定时炸弹）。现改为：
 *
 * 1. 生成真实 RSA-2048 密钥对，私钥经 [SecretEncryptionService] AES-256-GCM 加密落库；
 * 2. 新 key 落库前先自检（PEM 双向解析 + sign/verify 往返），自检失败保持现状并告警，
 *    绝不降级旧 key；
 * 3. 切换成功后发布 [ApplicationJwksCacheEvictEvent]，JWKS 进程内缓存即时失效。
 */
@Service
@Transactional(rollbackFor = [Exception::class])
open class ApplicationKeyRotationService(
    private val applicationKeyService: IApplicationKeyService,
    private val internalService: IApplicationKeyInternalService,
    private val applicationService: IApplicationService,
    private val secretEncryptionService: SecretEncryptionService,
    private val eventPublisher: ApplicationEventPublisher
) {

    // 081/082：轮换结果指标（uiam_key_rotation_result{status=ok|failed}）——
    // 088 修复前该 job 会静默写入不可用密钥，是"必然触发却无人知晓"的最高危静默故障
    private var authnMetrics: net.uiam.authn.metrics.AuthnMetrics? = null

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    fun setAuthnMetrics(metrics: net.uiam.authn.metrics.AuthnMetrics) {
        this.authnMetrics = metrics
    }


    private val log = LoggerFactory.getLogger(ApplicationKeyRotationService::class.java)

    companion object {
        private const val KEY_ROTATION_DAYS = 30L
        private const val TOKEN_VALIDITY_HOURS = 1L
        private const val GRACE_PERIOD_HOURS = 24L
        private const val ROTATION_ADVANCE_DAYS = 7L
        private const val PRIORITY_ACTIVE = 100
        private const val PRIORITY_PASSIVE = 50
    }

    /** 定时入口已迁任务中心（applicationKeyRotationJobHandler，每日 02:00 归 job_definitions 正本）；
     *  手动轮换走 rotateNow（POST /admv1/applications/{id}/keys/rotate）不受影响 */
    open fun rotateApplicationKeys() {
        val now = Instant.now()

        log.info("Starting application key rotation check at $now")

        try {
            val applications = applicationService.listActiveApplications()

            if (applications.isEmpty()) {
                log.warn("No active applications found for key rotation")
                return
            }

            var rotatedCount = 0
            for (application in applications) {
                try {
                    val appId = application.internalId ?: continue
                    if (rotateKeyForApplication(appId, now)) {
                        rotatedCount++
                    }
                } catch (e: Exception) {
                    log.error("Failed to rotate keys for application: ${application.name}", e)
                }
            }

            log.info("Key rotation check completed. Rotated $rotatedCount keys")
            authnMetrics?.keyRotationResult("ok")
        } catch (e: Exception) {
            log.error("Error during key rotation", e)
            authnMetrics?.keyRotationResult("failed")
        }
    }

    /**
     * 手动轮换入口（POST /admv1/applications/{id}/keys/rotate）。
     *
     * 与定时任务同一套原子动作：真实密钥 + 自检 + 旧 key 转 PASSIVE + 事件失效缓存。
     * 此前控制器直接调 generateInitialKey 追加新 ACTIVE key 而不降级旧 key，
     * 会留下双 ACTIVE 行导致签名密钥不确定。
     *
     * @return 新 key；应用无现存 ACTIVE key 时走初始生成路径，返回生成结果
     */
    @Transactional
    open fun rotateNow(appId: Long): ApplicationKeyEntity? {
        val now = Instant.now()
        val currentKey = internalService.findActiveKeyEntity(appId)
            ?: return internalService.generateInitialKey(appId).also { publishEvict(appId, it.kid) }

        rotateKey(currentKey, now)
        return internalService.findActiveKeyEntity(appId)
    }

    private fun rotateKeyForApplication(appId: Long, now: Instant): Boolean {
        val currentKey = internalService.findActiveKeyEntity(appId)

        if (currentKey == null) {
            log.info("No active key found for application $appId, generating initial key")
            internalService.generateInitialKey(appId)
            publishEvict(appId, null)
            return true
        }

        if (shouldRotate(currentKey, now)) {
            rotateKey(currentKey, now)
            return true
        }

        cleanupObsoleteKeys(appId, now)
        return false
    }

    private fun shouldRotate(key: ApplicationKeyEntity, now: Instant): Boolean {
        val rotationThreshold = key.retiredAt ?: return false
        val daysUntilRotation = java.time.Duration.between(now, rotationThreshold).toDays()
        return daysUntilRotation <= ROTATION_ADVANCE_DAYS
    }

    private fun rotateKey(oldKey: ApplicationKeyEntity, now: Instant) {
        val appId = oldKey.appId
            ?: throw IllegalStateException("Application key missing appId: ${oldKey.kid}")

        // 1. 生成真实密钥对 + 新 key 自检（fail-closed：自检不过不碰旧 key）
        val (privateKeyPem, publicKeyPem) = RsaKeyGenerator.generateKeyPair(2048)
        verifyKeyPairUsable(privateKeyPem, publicKeyPem, appId)

        val newKid = RsaKeyGenerator.generateKid(appId.toString())

        val newKey = ApplicationKeyEntity(
            id = null,
            appId = appId,
            kid = newKid,
            // 私钥密文落库（AES-256-GCM）；旧 key 的明文存量随本次替换消亡
            privateKeyEncrypted = secretEncryptionService.encrypt(privateKeyPem),
            publicKey = publicKeyPem,
            algorithm = "RS256",
            useStatus = ApplicationKeyEntity.KeyStatus.ACTIVE.value,
            priority = PRIORITY_ACTIVE,
            keyType = ApplicationKeyEntity.KeyType.AUTO.value,
            rotationEnabled = 1,
            rotationPeriodDays = KEY_ROTATION_DAYS.toInt(),
            activatedAt = now,
            retiredAt = now.plus(java.time.Duration.ofDays(KEY_ROTATION_DAYS)),
            expiredAt = null,
            createdAt = now,
            updatedAt = now,
            deletedAt = null
        )

        // 2. 旧 key 转 PASSIVE：宽限期 = access token TTL(1h) + 24h，窗口内新旧 kid 并存可验签
        oldKey.useStatus = ApplicationKeyEntity.KeyStatus.PASSIVE.value
        oldKey.priority = PRIORITY_PASSIVE
        oldKey.expiredAt = now.plus(
            java.time.Duration.ofHours(TOKEN_VALIDITY_HOURS + GRACE_PERIOD_HOURS)
        )
        oldKey.updatedAt = now

        // 3. 同事务写入；saveAll 失败时整体回滚，旧 key 保持 ACTIVE
        val saved = internalService.saveAll(listOf(oldKey, newKey))

        if (saved) {
            publishEvict(appId, newKid)
            log.info("Rotated key for application {}: {} -> {}", appId, oldKey.kid, newKid)
        } else {
            log.error("Failed to rotate keys for application {}", appId)
        }
    }

    /**
     * 新密钥可用性自检：PEM 双向解析 + sign/verify 往返。
     * 任何一步失败抛异常终止轮换（事务回滚、旧 key 不动），杜绝"半成品密钥顶掉可用密钥"。
     */
    private fun verifyKeyPairUsable(privateKeyPem: String, publicKeyPem: String, appId: Long) {
        val privateKey = try {
            RsaKeyGenerator.parsePrivateKey(privateKeyPem)
        } catch (e: Exception) {
            throw IllegalStateException("Generated private key PEM is not parseable for app $appId", e)
        }
        val publicKey = try {
            RsaKeyGenerator.parsePublicKey(publicKeyPem)
        } catch (e: Exception) {
            throw IllegalStateException("Generated public key PEM is not parseable for app $appId", e)
        }

        val probe = "uiam-rotation-selfcheck-$appId".toByteArray(Charsets.UTF_8)
        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(privateKey)
        signer.update(probe)
        val signatureBytes = signer.sign()

        val verifier = Signature.getInstance("SHA256withRSA")
        verifier.initVerify(publicKey)
        verifier.update(probe)
        if (!verifier.verify(signatureBytes)) {
            throw IllegalStateException("Generated key pair fails sign/verify round-trip for app $appId")
        }
    }

    private fun cleanupObsoleteKeys(appId: Long, now: Instant) {
        val obsoleteKeys = applicationKeyService.findObsoleteKeys(appId, now)

        if (obsoleteKeys.isNotEmpty()) {
            val ids = obsoleteKeys.mapNotNull { it.internalId }
            val deleted = internalService.deleteAllByIds(ids)

            if (deleted) {
                log.info("Deleted ${obsoleteKeys.size} obsolete keys for application $appId")
            } else {
                log.error("Failed to delete obsolete keys for application $appId")
            }
        }
    }

    /**
     * JWKS 缓存失效：发布事件，由各缓存持有方（protocol-oidc 的 JWK Source、
     * authn-biz 的应用级 JWKS 端点缓存）监听清空。多实例下各实例的进程内缓存
     * 依赖 TTL 兜底（≤300s），轮换窗口设计已覆盖该延迟。
     */
    private fun publishEvict(appId: Long, newKid: String?) {
        try {
            eventPublisher.publishEvent(ApplicationJwksCacheEvictEvent(appId = appId, kid = newKid))
        } catch (e: Exception) {
            log.warn("Failed to publish JWKS cache evict event for app $appId", e)
        }
    }
}
