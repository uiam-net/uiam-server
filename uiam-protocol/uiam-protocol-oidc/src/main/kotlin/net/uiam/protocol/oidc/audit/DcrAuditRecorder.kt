package net.uiam.protocol.oidc.dcr

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.IAuditLogService

/**
 * DCR 注册端点审计（RFC7591/S091 FR5）：注册成功/失败留痕。
 *
 * 复用 006 模式：`ObjectProvider<IAuditLogService>` 静默降级（协议模块独立
 * 测试/裁剪部署无审计装配时只打 debug 日志），saveAsync 不阻断注册响应。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
class DcrAuditRecorder(
    private val auditServiceProvider: ObjectProvider<IAuditLogService>
) {

    private val logger = LoggerFactory.getLogger(DcrAuditRecorder::class.java)

    fun recordSuccess(clientId: String, source: String, clientName: String?) =
        record(
            action = AuditActionEnum.CREATE,
            description = "RFC 7591 动态客户端注册成功（clientId=$clientId, source=$source, clientName=$clientName）"
        )

    fun recordFailure(source: String, error: String, description: String?) =
        record(
            action = AuditActionEnum.LOGIN_FAILED,
            description = "RFC 7591 动态客户端注册失败（source=$source, error=$error, detail=$description）"
        )

    private fun record(action: AuditActionEnum, description: String) {
        val auditService = auditServiceProvider.getIfAvailable()
        if (auditService == null) {
            logger.debug("audit service unavailable, skip dcr audit: {}", description)
            return
        }
        runCatching {
            auditService.saveAsync(
                AuditLogEntity(
                    auditType = AuditTypeEnum.SECURITY.code,
                    action = action.code,
                    module = MODULE,
                    description = description
                )
            )
        }.onFailure { logger.warn("dcr audit failed: {}", it.message) }
    }

    companion object {
        private const val MODULE = "OIDC 动态客户端注册"
    }
}
