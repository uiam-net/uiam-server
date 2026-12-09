package net.uiam.authn.listener

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import org.springframework.transaction.event.TransactionPhase
import org.springframework.transaction.event.TransactionalEventListener
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.event.ApplicationCreatedEvent

/**
 * 应用密钥生成监听器
 *
 * 监听应用创建事件，自动保存密钥对到数据库
 *
 * @author UIAM Team
 */
@Component
class ApplicationKeyGenerationListener(
    private val applicationKeyService: IApplicationKeyService,
    private val applicationAdminService: IApplicationAdminService
) {

    private val log = LoggerFactory.getLogger(ApplicationKeyGenerationListener::class.java)

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun handleApplicationCreated(event: ApplicationCreatedEvent) {
        log.info("收到应用创建事件，开始确保应用密钥存在: applicationId={}", event.applicationId)
        try {
            val application = applicationAdminService.getApplication(event.applicationId)
            val appId = application?.internalId
                ?: throw IllegalStateException("Application internal ID not available: ${event.applicationId}")

            applicationKeyService.ensureActiveKey(appId)
            log.info("应用密钥准备完成: applicationId={}", event.applicationId)
        } catch (e: Exception) {
            log.error("应用密钥准备失败: applicationId={}, error={}", event.applicationId, e.message, e)
        }
    }
}