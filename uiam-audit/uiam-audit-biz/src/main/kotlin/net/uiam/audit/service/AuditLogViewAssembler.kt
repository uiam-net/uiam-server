package net.uiam.audit.service

import org.springframework.stereotype.Component
import net.uiam.audit.domain.convert.toResp
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.resp.AuditLogResp

@Component
class AuditLogViewAssembler(
    private val identifierResolver: AuditIdentifierResolver
) {

    fun toResp(entity: AuditLogEntity): AuditLogResp {
        return entity.toResp(
            externalId = entity.uuid,
            tenantId = identifierResolver.resolveTenantUuidByCode(entity.tenantCode),
            userId = identifierResolver.resolveUserUuid(entity.userId),
            targetId = identifierResolver.resolveTargetUuid(entity.targetType, entity.targetId),
            onBehalfOfUserId = identifierResolver.resolveUserUuid(entity.onBehalfOfId)
        )
    }
}
