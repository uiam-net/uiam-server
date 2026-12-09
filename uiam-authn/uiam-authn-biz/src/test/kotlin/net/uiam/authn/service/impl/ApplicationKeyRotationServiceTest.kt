package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.mockito.Mockito.verify
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authn.domain.entity.ApplicationKeyEntity
import net.uiam.authn.event.ApplicationJwksCacheEvictEvent
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.util.RsaKeyGenerator
import net.uiam.core.service.security.SecretEncryptionService
import java.time.Instant

/**
 * [ApplicationKeyRotationService] 单测（integration-scenarios 088）。
 *
 * 核心回归：轮换必须生成**真实可用**的 RSA-2048 密钥（TODO PEM 是 23 天后的
 * 全局签发中断源），私钥密文落库，旧 key 转 PASSIVE 且带 25h 宽限，
 * 成功后发布 JWKS 缓存失效事件。
 */
class ApplicationKeyRotationServiceTest {

    private val applicationKeyService = mock(net.uiam.authn.service.IApplicationKeyService::class.java)
    private val internalService = mock(net.uiam.authn.service.IApplicationKeyInternalService::class.java)
    private val applicationService = mock(net.uiam.authn.service.IApplicationService::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val applicationRepository = mock(ApplicationRepository::class.java)

    private lateinit var encryptionService: SecretEncryptionService
    private lateinit var service: ApplicationKeyRotationService

    private val stubEnv = object : org.springframework.core.env.Environment {
        override fun getActiveProfiles(): Array<String> = emptyArray()
        override fun getDefaultProfiles(): Array<String> = emptyArray()
        override fun acceptsProfiles(vararg profiles: String): Boolean = false
        override fun acceptsProfiles(profiles: org.springframework.core.env.Profiles): Boolean = false
        override fun containsProperty(key: String): Boolean = false
        override fun resolvePlaceholders(text: String): String = text
        override fun resolveRequiredPlaceholders(text: String): String = text
        override fun getProperty(key: String): String? = null
        override fun getProperty(key: String, defaultValue: String): String = defaultValue
        override fun <T : Any> getProperty(key: String, targetType: Class<T>): T? = null
        override fun <T : Any> getProperty(key: String, targetType: Class<T>, defaultValue: T): T = defaultValue
        override fun getRequiredProperty(key: String): String = ""
        override fun <T : Any> getRequiredProperty(key: String, targetType: Class<T>): T =
            throw IllegalStateException("unsupported")
    }

    @BeforeEach
    fun setUp() {
        System.setProperty("UIAM_MASTER_KEY", "test-master-key-rotation")
        encryptionService = SecretEncryptionService(stubEnv)
        service = ApplicationKeyRotationService(
            applicationKeyService = applicationKeyService,
            internalService = internalService,
            applicationService = applicationService,
            secretEncryptionService = encryptionService,
            eventPublisher = eventPublisher
        )
    }

    private fun activeKey(appId: Long = 5L): ApplicationKeyEntity = ApplicationKeyEntity(
        id = 100L,
        appId = appId,
        kid = "old-kid",
        privateKeyEncrypted = "legacy-plaintext-pem",
        publicKey = "legacy-public-pem",
        algorithm = "RS256",
        useStatus = ApplicationKeyEntity.KeyStatus.ACTIVE.value,
        priority = 100,
        keyType = ApplicationKeyEntity.KeyType.AUTO.value,
        rotationEnabled = 1,
        rotationPeriodDays = 30,
        activatedAt = Instant.now().minusSeconds(60L * 60 * 24 * 25),
        retiredAt = Instant.now().plusSeconds(60L * 60 * 24 * 2),
        expiredAt = null,
        createdAt = Instant.now().minusSeconds(60L * 60 * 24 * 25),
        updatedAt = Instant.now(),
        deletedAt = null
    )

    private fun dummyEvent(): ApplicationJwksCacheEvictEvent = ApplicationJwksCacheEvictEvent(appId = -1L)

    @Test
    fun `rotateNow writes real parseable key pair, demotes old key with grace, and evicts jwks cache`() {
        val oldKey = activeKey()

        // saveAll 捕获新旧两行；随后 findActiveKeyEntity 返回切换后的新 ACTIVE key
        val savedHolder = arrayOfNulls<List<ApplicationKeyEntity>>(1)
        `when`(internalService.saveAll(org.mockito.ArgumentMatchers.anyList())).thenAnswer { invocation ->
            @Suppress("UNCHECKED_CAST")
            savedHolder[0] = invocation.getArgument<List<ApplicationKeyEntity>>(0)
            true
        }
        `when`(internalService.findActiveKeyEntity(5L)).thenAnswer { _ ->
            savedHolder[0]?.lastOrNull() ?: oldKey
        }

        val resultKey = service.rotateNow(5L)

        val saved = savedHolder[0]
        assertNotNull(saved)
        assertEquals(2, saved!!.size)

        val savedOld = saved[0]
        val savedNew = saved[1]

        // 旧 key：PASSIVE + 宽限过期时间
        assertEquals(ApplicationKeyEntity.KeyStatus.PASSIVE.value, savedOld.useStatus)
        assertNotNull(savedOld.expiredAt)

        // 新 key：ACTIVE、真实可解析 PEM、私钥密文、全新 kid
        assertEquals(ApplicationKeyEntity.KeyStatus.ACTIVE.value, savedNew.useStatus)
        assertTrue(savedNew.kid != oldKey.kid)
        assertTrue(savedNew.privateKeyEncrypted.startsWith("enc:v1:"), "私钥必须密文落库")

        val decryptedPrivate = encryptionService.decrypt(savedNew.privateKeyEncrypted)
        assertTrue(decryptedPrivate.contains("BEGIN PRIVATE KEY"))
        // 标准 KeyFactory 可解析（回归 088 的 TODO PEM 定时炸弹）
        RsaKeyGenerator.parsePrivateKey(decryptedPrivate)
        RsaKeyGenerator.parsePublicKey(savedNew.publicKey)

        // JWKS 缓存失效事件
        val eventCaptor = ArgumentCaptor.forClass(ApplicationJwksCacheEvictEvent::class.java)
        verify(eventPublisher).publishEvent(eventCaptor.capture() ?: dummyEvent())
        assertEquals(5L, eventCaptor.value.appId)

        // 返回值 = 切换后的新 ACTIVE key
        assertNotNull(resultKey)
        assertEquals(savedNew.kid, resultKey!!.kid)
    }

    @Test
    fun `rotateNow without existing active key generates initial key encrypted and evicts cache`() {
        val realInternal = ApplicationKeyInternalServiceImpl(applicationRepository, encryptionService)
        val serviceWithRealInternal = ApplicationKeyRotationService(
            applicationKeyService, realInternal, applicationService, encryptionService, eventPublisher
        )
        // 仓储桩：无 ACTIVE key、插入成功（any() 对非空 Kotlin 参数需 ?: dummy 兜底）
        `when`(applicationRepository.findActiveKey(5L)).thenReturn(null)
        `when`(
            applicationRepository.insertKey(
                org.mockito.ArgumentMatchers.any(ApplicationKeyEntity::class.java) ?: activeKey()
            )
        ).thenReturn(1)

        val created = serviceWithRealInternal.rotateNow(5L)

        assertNotNull(created)
        assertTrue(created!!.privateKeyEncrypted.startsWith("enc:v1:"))
        RsaKeyGenerator.parsePrivateKey(encryptionService.decrypt(created.privateKeyEncrypted))
        RsaKeyGenerator.parsePublicKey(created.publicKey)

        val eventCaptor = ArgumentCaptor.forClass(ApplicationJwksCacheEvictEvent::class.java)
        verify(eventPublisher).publishEvent(eventCaptor.capture() ?: dummyEvent())
        assertEquals(5L, eventCaptor.value.appId)
    }

    @Test
    fun `rotation failure leaves old key untouched - no demote without verified new key`() {
        val oldKey = activeKey()
        `when`(internalService.findActiveKeyEntity(5L)).thenReturn(oldKey)
        // saveAll 失败（落库异常场景）
        `when`(internalService.saveAll(org.mockito.ArgumentMatchers.anyList())).thenReturn(false)

        service.rotateNow(5L)

        // saveAll 失败 → 不发布失效事件（旧 key 行未被确认写入）
        verify(eventPublisher, Mockito.never()).publishEvent(org.mockito.ArgumentMatchers.any(ApplicationJwksCacheEvictEvent::class.java))
    }
}
