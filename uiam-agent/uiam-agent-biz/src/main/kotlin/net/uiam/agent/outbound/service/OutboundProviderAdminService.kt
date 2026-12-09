package net.uiam.agent.outbound.service

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.agent.outbound.domain.req.OutboundProviderCreateReq
import net.uiam.agent.outbound.domain.req.OutboundProviderUpdateReq
import net.uiam.agent.outbound.domain.req.OutboundToolAuthzCreateReq
import net.uiam.agent.outbound.domain.resp.OutboundGrantResp
import net.uiam.agent.outbound.domain.resp.OutboundProviderResp
import net.uiam.agent.outbound.domain.resp.OutboundToolAuthzResp
import net.uiam.agent.outbound.repository.OutboundGrantRecord
import net.uiam.agent.outbound.repository.OutboundGrantRepository
import net.uiam.agent.outbound.repository.OutboundProviderRecord
import net.uiam.agent.outbound.repository.OutboundProviderRepository
import net.uiam.agent.outbound.repository.OutboundToolAuthzRecord
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.security.SecretEncryptionService
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult

@Service
@Transactional(rollbackFor = [Exception::class])
open class OutboundProviderAdminService(
    private val providerRepository: OutboundProviderRepository,
    private val grantRepository: OutboundGrantRepository,
    private val toolAuthzRepository: OutboundToolAuthzRepository,
    private val agentIdentityRepository: AgentIdentityRepository,
    private val secretEncryptionService: SecretEncryptionService
) {
    open fun createProvider(req: OutboundProviderCreateReq): OutboundProviderResp {
        val tenantId = requireTenantId()
        val code = req.code.trim().lowercase()
        if (providerRepository.findByCode(tenantId, code) != null) {
            throwError(ErrorCodeEnum.AGENT_OUTBOUND_PROVIDER_CODE_DUPLICATED, "Provider 编码已存在: $code")
        }
        val providerType = req.providerType.trim().uppercase()
        if (providerType !in VALID_PROVIDER_TYPES) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法 provider_type: ${req.providerType}")
        }
        val isolationMode = req.grantIsolationMode?.trim()?.uppercase() ?: "USER_SHARED"
        if (isolationMode !in VALID_ISOLATION_MODES) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法 grant_isolation_mode: $isolationMode")
        }
        val userId = RequestContext.getUserId()
        val entity = OutboundProviderRecord(
            id = providerRepository.nextId(),
            uuid = UuidUtils.generateV7(),
            tenantId = tenantId,
            code = code,
            displayName = req.displayName.trim(),
            description = req.description,
            providerType = providerType,
            grantIsolationMode = isolationMode,
            authorizationUrl = req.authorizationUrl?.trim(),
            tokenUrl = req.tokenUrl?.trim(),
            revocationUrl = req.revocationUrl?.trim(),
            clientId = req.clientId?.trim(),
            clientSecretEncrypted = req.clientSecret?.takeIf { it.isNotBlank() }?.let(secretEncryptionService::encrypt),
            defaultScopes = req.defaultScopes?.let(JacksonUtils::convertJsonStr),
            allowedRedirectUris = req.allowedRedirectUris?.let(JacksonUtils::convertJsonStr),
            targetAudience = req.targetAudience?.trim(),
            pkceEnabled = req.pkceEnabled ?: true,
            extraParams = req.extraParams?.let(JacksonUtils::convertJsonStr),
            status = req.status ?: 1,
            createdBy = userId,
            updatedBy = userId
        )
        providerRepository.insert(entity)
        return toProviderResp(entity)
    }

    open fun pageProviders(pageNum: Long, pageSize: Long): PageResult<OutboundProviderResp> {
        val tenantId = requireTenantId()
        val page = providerRepository.pageByTenant(tenantId, pageNum, pageSize)
        return PageResult.of(page.data.map(::toProviderResp), page.pagination.total, page.pagination.page, page.pagination.size)
    }

    open fun getProvider(uuid: String): OutboundProviderResp {
        val entity = providerRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.AGENT_OUTBOUND_PROVIDER_NOT_FOUND, "Provider 不存在: $uuid")
        return toProviderResp(entity)
    }

    open fun updateProvider(uuid: String, req: OutboundProviderUpdateReq): OutboundProviderResp {
        val entity = providerRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.AGENT_OUTBOUND_PROVIDER_NOT_FOUND, "Provider 不存在: $uuid")
        req.displayName?.let { entity.displayName = it.trim() }
        req.description?.let { entity.description = it }
        req.grantIsolationMode?.let { mode ->
            val upper = mode.trim().uppercase()
            if (upper !in VALID_ISOLATION_MODES) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法 grant_isolation_mode: $mode")
            }
            entity.grantIsolationMode = upper
        }
        req.authorizationUrl?.let { entity.authorizationUrl = it.trim() }
        req.tokenUrl?.let { entity.tokenUrl = it.trim() }
        req.revocationUrl?.let { entity.revocationUrl = it.trim() }
        req.clientId?.let { entity.clientId = it.trim() }
        req.clientSecret?.takeIf { it.isNotBlank() }?.let {
            entity.clientSecretEncrypted = secretEncryptionService.encrypt(it)
        }
        req.defaultScopes?.let { entity.defaultScopes = JacksonUtils.convertJsonStr(it) }
        req.allowedRedirectUris?.let { entity.allowedRedirectUris = JacksonUtils.convertJsonStr(it) }
        req.targetAudience?.let { entity.targetAudience = it.trim() }
        req.pkceEnabled?.let { entity.pkceEnabled = it }
        req.extraParams?.let { entity.extraParams = JacksonUtils.convertJsonStr(it) }
        req.status?.let { entity.status = it }
        entity.updatedBy = RequestContext.getUserId()
        providerRepository.update(entity)
        return toProviderResp(entity)
    }

    open fun deleteProvider(uuid: String): Boolean {
        val entity = providerRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.AGENT_OUTBOUND_PROVIDER_NOT_FOUND, "Provider 不存在: $uuid")
        providerRepository.softDelete(entity.id!!, RequestContext.getUserId())
        return true
    }

    // ========== 工具授权策略 CRUD ==========

    open fun createToolAuthz(req: OutboundToolAuthzCreateReq): OutboundToolAuthzResp {
        val tenantId = requireTenantId()
        val subjectType = req.subjectType.trim().uppercase()
        if (subjectType !in VALID_SUBJECT_TYPES) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法 subject_type: ${req.subjectType}")
        }
        val effect = req.effect.trim().uppercase()
        if (effect !in VALID_EFFECTS) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法 effect: ${req.effect}")
        }
        val agentId = req.agentUuid?.takeIf { it.isNotBlank() }?.let {
            agentIdentityRepository.findByUuid(it)?.id
                ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "Agent 不存在: $it")
        }
        val subjectId = when (subjectType) {
            "USER" -> toolAuthzRepository.resolveMembershipIdByUuid(tenantId, req.subjectUuid)
            "ROLE" -> toolAuthzRepository.resolveRoleIdByUuid(tenantId, req.subjectUuid)
            "ORGANIZATION" -> toolAuthzRepository.resolveOrgIdByUuid(tenantId, req.subjectUuid)
            else -> null
        } ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "主体不存在: ${req.subjectType}/${req.subjectUuid}")

        val userId = RequestContext.getUserId()
        val record = OutboundToolAuthzRecord(
            id = toolAuthzRepository.nextId(),
            uuid = UuidUtils.generateV7(),
            tenantId = tenantId,
            toolName = req.toolName.trim(),
            agentId = agentId,
            subjectType = subjectType,
            subjectId = subjectId,
            effect = effect,
            outboundProviderCode = req.outboundProviderCode?.trim()?.lowercase(),
            status = req.status ?: 1,
            createdBy = userId,
            updatedBy = userId
        )
        toolAuthzRepository.insert(record)
        return toToolAuthzResp(record, req.agentUuid, req.subjectUuid)
    }

    open fun pageToolAuthz(
        pageNum: Long,
        pageSize: Long,
        toolName: String? = null,
        effect: String? = null,
    ): PageResult<OutboundToolAuthzResp> {
        val tenantId = requireTenantId()
        val page = toolAuthzRepository.pageByTenant(tenantId, pageNum, pageSize, toolName, effect)
        val resps = page.data.map { rec ->
            val agentUuid = rec.agentId?.let { id -> agentIdentityRepository.findById(id)?.uuid }
            val subjectUuid = if (rec.subjectType != null && rec.subjectId != null) {
                toolAuthzRepository.resolveSubjectUuid(rec.subjectType!!, rec.subjectId!!)
            } else null
            toToolAuthzResp(rec, agentUuid, subjectUuid)
        }
        return PageResult.of(resps, page.pagination.total, page.pagination.page, page.pagination.size)
    }

    open fun deleteToolAuthz(uuid: String): Boolean {
        val rec = toolAuthzRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "工具授权规则不存在: $uuid")
        toolAuthzRepository.softDelete(rec.id!!, RequestContext.getUserId())
        return true
    }

    // ========== 管理员 Grant 查询与强撤 ==========

    open fun pageGrants(pageNum: Long, pageSize: Long): PageResult<OutboundGrantResp> {
        val tenantId = requireTenantId()
        val page = grantRepository.pageByTenant(tenantId, pageNum, pageSize)
        return PageResult.of(page.data.map(::toGrantResp), page.pagination.total, page.pagination.page, page.pagination.size)
    }

    open fun revokeGrantAdmin(uuid: String): OutboundGrantResp {
        val rec = grantRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.AGENT_OUTBOUND_GRANT_NOT_FOUND, "Grant 不存在: $uuid")
        grantRepository.updateStatus(rec.tenantId!!, rec.id!!, "REVOKED")
        rec.status = "REVOKED"
        return toGrantResp(rec)
    }

    fun toProviderResp(e: OutboundProviderRecord): OutboundProviderResp = OutboundProviderResp(
        id = e.uuid,
        internalId = e.id,
        code = e.code,
        displayName = e.displayName,
        description = e.description,
        providerType = e.providerType,
        grantIsolationMode = e.grantIsolationMode,
        authorizationUrl = e.authorizationUrl,
        tokenUrl = e.tokenUrl,
        revocationUrl = e.revocationUrl,
        clientId = e.clientId,
        hasClientSecret = !e.clientSecretEncrypted.isNullOrBlank(),
        defaultScopes = parseStringList(e.defaultScopes),
        allowedRedirectUris = parseStringList(e.allowedRedirectUris),
        targetAudience = e.targetAudience,
        pkceEnabled = e.pkceEnabled,
        extraParams = parseMap(e.extraParams),
        status = e.status,
        createdAt = e.createdAt,
        updatedAt = e.updatedAt
    )

    fun toGrantResp(g: OutboundGrantRecord): OutboundGrantResp {
        val provider = g.providerId?.let(providerRepository::findById)
        val agentUuid = g.agentId?.let { agentIdentityRepository.findById(it)?.uuid }
        val membershipUuid = g.membershipId?.let(grantRepository::membershipUuidById)
        return OutboundGrantResp(
            id = g.uuid,
            internalId = g.id,
            providerCode = provider?.code,
            providerDisplayName = provider?.displayName,
            membershipUuid = membershipUuid,
            internalMembershipId = g.membershipId,
            agentUuid = agentUuid,
            internalAgentId = g.agentId,
            tokenType = g.tokenType,
            grantedScopes = parseStringList(g.grantedScopes),
            expiresAt = g.expiresAt,
            externalAccountId = g.externalAccountId,
            status = g.status,
            lastRefreshedAt = g.lastRefreshedAt,
            lastUsedAt = g.lastUsedAt,
            createdAt = g.createdAt
        )
    }

    private fun toToolAuthzResp(
        r: OutboundToolAuthzRecord,
        agentUuid: String?,
        subjectUuid: String?
    ): OutboundToolAuthzResp = OutboundToolAuthzResp(
        id = r.uuid,
        internalId = r.id,
        toolName = r.toolName,
        agentUuid = agentUuid,
        internalAgentId = r.agentId,
        subjectType = r.subjectType,
        subjectUuid = subjectUuid,
        internalSubjectId = r.subjectId,
        effect = r.effect,
        outboundProviderCode = r.outboundProviderCode,
        status = r.status,
        createdAt = r.createdAt
    )

    private fun requireTenantId(): Long =
        RequestContext.getTenantId() ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")

    private fun parseStringList(json: String?): List<String>? =
        json?.takeIf { it.isNotBlank() }?.let { runCatching { JacksonUtils.parseList(it, String::class.java) }.getOrNull() }

    @Suppress("UNCHECKED_CAST")
    private fun parseMap(json: String?): Map<String, Any?>? =
        json?.takeIf { it.isNotBlank() }?.let { runCatching { JacksonUtils.parseMap(it) as? Map<String, Any?> }.getOrNull() }

    companion object {
        const val EFFECT_REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
        private val VALID_PROVIDER_TYPES = setOf("OAUTH2_AUTH_CODE", "OAUTH2_CLIENT_CREDENTIALS", "UIAM_TOKEN_EXCHANGE")
        private val VALID_ISOLATION_MODES = setOf("USER_SHARED", "PER_AGENT")
        private val VALID_SUBJECT_TYPES = setOf("USER", "ROLE", "ORGANIZATION")
        /** `REQUIRE_APPROVAL` = 逐工具 HITL：放行前必须凭 Execution Mandate 或审批单（16 字符，列宽内）。 */
        private val VALID_EFFECTS = setOf("ALLOW", "DENY", EFFECT_REQUIRE_APPROVAL)
    }
}
