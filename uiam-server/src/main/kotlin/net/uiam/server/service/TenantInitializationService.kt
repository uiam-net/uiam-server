package net.uiam.server.service

import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Propagation
import org.springframework.transaction.annotation.Transactional
import org.springframework.transaction.event.TransactionPhase
import org.springframework.transaction.event.TransactionalEventListener
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.event.ApplicationCreatedEvent
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SpaceRepository

import java.time.OffsetDateTime

/**
 * 租户初始化服务
 *
 * 监听 TenantCreatedEvent，负责初始化默认资源（默认应用、membership 等）
 *
 * @author UIAM Team
 */
@Service
class TenantInitializationService(
    private val applicationStore: ApplicationRepository,
    private val eventPublisher: ApplicationEventPublisher,
    private val spaceRepository: SpaceRepository? = null
) {

    private val logger = LoggerFactory.getLogger(TenantInitializationService::class.java)

    /**
     * 监听租户创建事件，初始化默认登录应用和 membership
     *
     * 使用 AFTER_COMMIT 阶段，确保租户事务已提交后再执行初始化
     */
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    fun onTenantCreated(event: net.uiam.core.domain.event.TenantCreatedEvent) {
        logger.info("收到租户创建事件，开始初始化: tenantId={}, tenantCode={}",
            event.tenantId, event.tenantCode)

        initializeDefaultLoginApplication(
            tenantId = event.tenantId,
            tenantCode = event.tenantCode,
            defaultSpaceId = event.defaultSpaceId
        )
    }

    /**
     * 初始化默认登录应用
     */
    fun initializeDefaultLoginApplication(
        tenantId: Long,
        tenantCode: String?,
        defaultSpaceId: String?
    ) {
        logger.info("为租户创建默认登录应用: tenantId={}, tenantCode={}", tenantId, tenantCode)

        // 1. 生成客户端 ID
        val tenantCodeVal = tenantCode ?: "tenant_${tenantId}"
        val loginClientId = "${tenantCodeVal}-login-client"

        // 2. 检查是否已存在
        val existingApp = applicationStore.findAppByName(tenantId, "UIAM Login Client")

        if (existingApp != null) {
            logger.info("租户默认登录应用已存在: clientId={}, applicationId={}",
                existingApp.clientId, existingApp.id)
            // 更新状态为激活（如果已禁用）
            if (existingApp.status != 1) {
                existingApp.status = 1
                existingApp.updatedAt = OffsetDateTime.now()
                applicationStore.updateApp(existingApp)
                logger.info("已激活默认登录应用: applicationId={}", existingApp.id)
            }
            return
        }

        // 3. 创建默认登录应用
        val resolvedDefaultSpaceCode = resolveDefaultSpaceCode(tenantId, defaultSpaceId)
        val now = OffsetDateTime.now()
        val application = ApplicationEntity(
            tenantId = tenantId,
            clientId = loginClientId,
            name = "UIAM Login Client",
            // client_name 列 NOT NULL 且无默认值（PG 实锤，缺省直插会让监听器吞错、login-client 静默缺失）
            clientName = "UIAM Login Client",
            description = "租户默认登录客户端，用于用户名密码登录",
            type = "Traditional",
            secret = "secret",
            authenticationMethod = "client_secret_basic",
            allowedScopes = "[\"openid\", \"profile\", \"email\"]",
            allowedGrantTypes = "[\"password\", \"authorization_code\", \"refresh_token\"]",
            accessTokenValidity = 3600,
            refreshTokenValidity = 2592000,
            isThirdParty = false,
            defaultSpaceCode = resolvedDefaultSpaceCode,
            isCrossTenant = false,
            status = 1,
            createdAt = now,
            updatedAt = now
        )

        applicationStore.insertApp(application)
        logger.info("租户默认登录应用创建成功: applicationId={}, clientId={}",
            application.id, application.clientId)

        application.uuid?.let {
            eventPublisher.publishEvent(ApplicationCreatedEvent(it))
            logger.info("已发布默认登录应用创建事件: applicationId={}", it)
        }
    }

    /**
     * 解析租户默认登录应用的 `default_space_code`：
     * 优先使用事件携带的 defaultSpaceId；否则优先命中 `"default"` 空间，次选 `"portal"` 空间，均不存在则 null。
     */
    private fun resolveDefaultSpaceCode(tenantId: Long, defaultSpaceId: String?): String? {
        val repo = spaceRepository ?: return "default"
        val resolvedById = defaultSpaceId?.takeIf { it.isNotBlank() }?.let { raw ->
            runWithoutTenantFilter {
                runCatching {
                    repo.findSpaceByUuid(raw) ?: raw.toLongOrNull()?.let { repo.findSpaceById(it) }
                }.getOrNull()?.code
            }
        }
        if (!resolvedById.isNullOrBlank()) {
            return resolvedById
        }
        if (runCatching { repo.findSpaceByCode(tenantId, "default") }.getOrNull() != null) {
            return "default"
        }
        if (runCatching { repo.findSpaceByCode(tenantId, "portal") }.getOrNull() != null) {
            return "portal"
        }
        return null
    }
}
