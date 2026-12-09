package net.uiam.audit.domain.convert

import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.resp.AuditLogResp

/**
 * 审计日志实体转换扩展
 *
 * @author UIAM Team
 */

/**
 * 将 AuditLogEntity 转换为 AuditLogResp
 */
fun AuditLogEntity.toResp(
    externalId: String? = uuid,
    tenantId: String? = tenantCode,
    userId: String? = null,
    targetId: String? = null,
    onBehalfOfUserId: String? = null
): AuditLogResp {
    return AuditLogResp(
        id = externalId,
        internalId = id,
        tenantId = tenantId,
        auditType = auditType,
        action = action,
        actionType = action, // 别名
        module = module,
        description = description,
        userId = userId,
        internalUserId = this.userId,
        username = username,
        realName = realName,
        operatorName = realName ?: username, // 别名
        subjectType = subjectType,
        onBehalfOfUserId = onBehalfOfUserId,
        internalOnBehalfOfId = this.onBehalfOfId,
        onBehalfOfName = onBehalfOfName,
        actChain = actChain,
        targetType = targetType,
        targetId = targetId,
        internalTargetId = this.targetId,
        targetName = targetName,
        requestUrl = requestUrl,
        path = requestUrl, // 别名
        requestMethod = requestMethod,
        method = requestMethod, // 别名
        requestParams = requestParams,
        params = requestParams, // 别名
        requestBody = requestBody,
        clientIp = clientIp,
        ipAddress = clientIp, // 别名
        userAgent = userAgent,
        result = result,
        statusCode = responseCode ?: if (result == "SUCCESS") 1 else 0,
        errorMessage = errorMessage,
        duration = duration,
        riskLevel = riskLevel,
        traceId = traceId,
        deviceType = deviceType,
        browserName = browserName,
        osName = osName,
        location = location,
        createdAt = createdAt
    )
}
