package net.uiam.authz.service.impl

import org.springframework.beans.factory.ObjectProvider
import org.springframework.stereotype.Service
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.enums.RemediationTypeEnum
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.domain.rag.RagDocumentCandidate
import net.uiam.authz.domain.rag.RagFilterDocumentsReq
import net.uiam.authz.domain.rag.RagFilterDocumentsResp
import net.uiam.authz.domain.rag.RagSearchFilterReq
import net.uiam.authz.domain.rag.RagSearchFilterResp
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.AgentRagGuardSpi
import net.uiam.authz.service.IPermissionService
import net.uiam.authz.service.IPolicyDecisionService
import net.uiam.authz.service.RebacEngineSpi
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.identity.IMembershipBaseService

/**
 * RAG / 知识库双段权限过滤服务（ADR-5）：
 * - Pre-filter：下推 Space / DataScope / 组织 / 角色 / 密级 / ReBAC 谓词到向量库；
 * - Post-filter：对召回候选文档批量裁剪（含密级上限、DataScope、文档 ACL 与 ReBAC）。
 */
@Service
open class RagAuthorizationService(
    private val permissionService: IPermissionService,
    private val subjectRoleRepository: SubjectRoleRepository,
    private val membershipService: IMembershipBaseService,
    private val rebacSpiProvider: ObjectProvider<RebacEngineSpi>? = null,
    private val agentRagGuardSpiProvider: ObjectProvider<AgentRagGuardSpi>? = null,
    private val policyDecisionServiceProvider: ObjectProvider<IPolicyDecisionService>? = null
) {
    companion object {
        private val CLASSIFICATION_ORDER = listOf("PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET")
    }

    open fun buildSearchFilter(req: RagSearchFilterReq): RagSearchFilterResp {
        val tenantId = RequestContext.requireTenantId()
        val tenantCode = RequestContext.getTenantCode().ifBlank { tenantId.toString() }
        val agentGuard = req.agentUuid?.takeIf { it.isNotBlank() }?.let { uuid ->
            runCatching { agentRagGuardSpiProvider?.ifAvailable?.resolve(tenantId, uuid) }.getOrNull()
        }
        if (agentGuard != null && !agentGuard.active) {
            return RagSearchFilterResp(
                tenantCode = tenantCode,
                spaceUuid = req.spaceUuid,
                allowed = false,
                dataScope = DataScopeEnum.SELF.name,
                maxClassification = "PUBLIC",
                allowedClassificationLevels = emptyList(),
                filterPredicate = mapOf("allowed" to false, "reason" to "AGENT_INACTIVE")
            )
        }
        val (subjectId, subjectUuid) = resolveSubject(req.subjectMembershipUuid)

        val dataScope = permissionService.getUserDataScope(subjectId)
        val roleCodes = subjectRoleRepository.selectAllEffectiveRoles(subjectId)
            .mapNotNull { it.code?.takeIf { c -> c.isNotBlank() } }
            .distinct()
        val scopeType = (dataScope.type ?: DataScopeEnum.SELF).name
        val maxClass = clampTighterClassification(req.maxDataClassification, agentGuard?.maxDataClassification)
        val allowedClasses = allowedClassificationsUpTo(maxClass)

        val rebacSpi = runCatching { rebacSpiProvider?.ifAvailable }.getOrNull()
        val rebacObjectIds = rebacSpi?.listAccessibleObjectIds(
            tenantId = tenantId,
            spaceId = RequestContext.getSpaceId(),
            subjectKey = "user:$subjectUuid",
            relation = req.action,
            objectType = req.objectType
        )

        val predicate = buildMap<String, Any?> {
            put("tenant_code", tenantCode)
            req.spaceUuid?.takeIf { it.isNotBlank() }?.let { put("space_uuid", it) }
            put("data_scope", scopeType)
            put("org_uuids", dataScope.deptIds)
            put("role_codes", roleCodes)
            put("owner_membership_uuid", subjectUuid)
            put("allowed_classifications", allowedClasses)
            if (rebacObjectIds != null) {
                put("rebac_object_ids", rebacObjectIds)
            }
        }

        return RagSearchFilterResp(
            tenantCode = tenantCode,
            spaceUuid = req.spaceUuid,
            allowed = true,
            dataScope = scopeType,
            allowedOrgIds = dataScope.deptIds,
            allowedRoleCodes = roleCodes,
            maxClassification = maxClass,
            allowedClassificationLevels = allowedClasses,
            rebacObjectIds = rebacObjectIds,
            filterPredicate = predicate
        )
    }

    open fun filterDocuments(req: RagFilterDocumentsReq): RagFilterDocumentsResp {
        val tenantId = RequestContext.requireTenantId()
        val agentGuard = req.agentUuid?.takeIf { it.isNotBlank() }?.let { uuid ->
            runCatching { agentRagGuardSpiProvider?.ifAvailable?.resolve(tenantId, uuid) }.getOrNull()
        }
        if (agentGuard != null && !agentGuard.active) {
            val allIds = req.documents.map { it.documentId }
            return RagFilterDocumentsResp(
                allowedDocumentIds = emptyList(),
                deniedDocumentIds = allIds,
                totalInput = req.documents.size,
                totalAllowed = 0
            )
        }
        val (subjectId, subjectUuid) = resolveSubject(req.subjectMembershipUuid)
        val dataScope = permissionService.getUserDataScope(subjectId)
        val roleCodes = subjectRoleRepository.selectAllEffectiveRoles(subjectId)
            .mapNotNull { it.code?.takeIf { c -> c.isNotBlank() } }
            .toSet()
        val maxClass = clampTighterClassification(req.maxDataClassification, agentGuard?.maxDataClassification)
        val allowedClasses = allowedClassificationsUpTo(maxClass).toSet()

        val preMatched = req.documents.filter { doc ->
            isDocumentAllowed(doc, req.spaceUuid, subjectUuid, dataScope.type ?: DataScopeEnum.SELF, dataScope.deptIds.toSet(), roleCodes, allowedClasses)
        }

        // Batch 2: 若配置了统一 PDP，叠加 ABAC 策略收紧过滤（仅显式 ABAC DENY/APPROVAL_REQUIRED 收紧）
        val pdp = runCatching { policyDecisionServiceProvider?.ifAvailable }.getOrNull()
        val abacFiltered = if (pdp != null && preMatched.isNotEmpty()) {
            val spaceId = RequestContext.getSpaceId()
            preMatched.filter { doc ->
                val resAttrs = buildMap<String, Any?> {
                    doc.classification?.let { put("classification", it) }
                    doc.orgUuid?.let { put("org_uuid", it) }
                    doc.ownerMembershipUuid?.let { put("owner_uuid", it) }
                    doc.spaceUuid?.let { put("space_uuid", it) }
                }
                val decision = runCatching {
                    pdp.decide(
                        AuthorizationRequest(
                            tenantId = tenantId,
                            spaceId = spaceId,
                            subject = SubjectDescriptor(userId = subjectId, attributes = mapOf("uuid" to subjectUuid)),
                            action = req.action,
                            resource = ResourceDescriptor(type = req.objectType, uuid = doc.documentId, attributes = resAttrs),
                            agent = req.agentUuid?.let { mapOf("agent_id" to it) } ?: emptyMap()
                        )
                    )
                }.getOrNull()
                decision == null ||
                    decision.remediation == RemediationTypeEnum.ALLOW ||
                    decision.reasonCode == "NO_MATCHING_POLICY" ||
                    decision.reasonCode == "PERMISSION_DENIED"
            }
        } else {
            preMatched
        }

        val rebacSpi = runCatching { rebacSpiProvider?.ifAvailable }.getOrNull()
        val finalAllowedIds = if (rebacSpi != null && abacFiltered.isNotEmpty()) {
            rebacSpi.filterAccessibleObjectIds(
                tenantId = tenantId,
                spaceId = RequestContext.getSpaceId(),
                subjectKey = "user:$subjectUuid",
                relation = req.action,
                objectType = req.objectType,
                candidateIds = abacFiltered.map { it.documentId }
            ).toSet()
        } else {
            abacFiltered.map { it.documentId }.toSet()
        }

        val allowedIds = req.documents.map { it.documentId }.filter { it in finalAllowedIds }
        val deniedIds = req.documents.map { it.documentId }.filter { it !in finalAllowedIds }
        return RagFilterDocumentsResp(
            allowedDocumentIds = allowedIds,
            deniedDocumentIds = deniedIds,
            totalInput = req.documents.size,
            totalAllowed = allowedIds.size
        )
    }

    private fun isDocumentAllowed(
        doc: RagDocumentCandidate,
        expectedSpaceUuid: String?,
        subjectUuid: String,
        scopeType: DataScopeEnum,
        allowedOrgIds: Set<String>,
        roleCodes: Set<String>,
        allowedClasses: Set<String>
    ): Boolean {
        if (!expectedSpaceUuid.isNullOrBlank() && !doc.spaceUuid.isNullOrBlank() && doc.spaceUuid != expectedSpaceUuid) {
            return false
        }
        val docClass = normalizeClassification(doc.classification)
        if (docClass != null && docClass !in allowedClasses) {
            return false
        }
        val hasExplicitAcl = !doc.allowedMembershipUuids.isNullOrEmpty() || !doc.allowedRoleCodes.isNullOrEmpty()
        if (hasExplicitAcl) {
            val memberHit = doc.allowedMembershipUuids?.contains(subjectUuid) == true
            val roleHit = doc.allowedRoleCodes?.any { it in roleCodes } == true
            if (!memberHit && !roleHit && doc.ownerMembershipUuid != subjectUuid) {
                return false
            }
        }
        return when (scopeType) {
            DataScopeEnum.ALL -> true
            DataScopeEnum.SELF -> doc.ownerMembershipUuid == subjectUuid
            DataScopeEnum.DEPT_ONLY, DataScopeEnum.DEPT_AND_SUB, DataScopeEnum.CUSTOM ->
                doc.ownerMembershipUuid == subjectUuid ||
                    (!doc.orgUuid.isNullOrBlank() && doc.orgUuid in allowedOrgIds)
        }
    }

    private fun resolveSubject(subjectMembershipUuid: String?): Pair<Long, String> {
        if (!subjectMembershipUuid.isNullOrBlank()) {
            val m = membershipService.getByUuid(subjectMembershipUuid.trim())
                ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员不存在: $subjectMembershipUuid")
            val id = m.internalId ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员内部ID缺失")
            return id to (m.id ?: subjectMembershipUuid.trim())
        }
        val currentId = RequestContext.requireUserId()
        val m = membershipService.getById(currentId)
        return currentId to (m?.id ?: currentId.toString())
    }

    private fun normalizeClassification(raw: String?): String? {
        val norm = raw?.trim()?.uppercase()?.takeIf { it.isNotEmpty() } ?: return null
        val mapped = when (norm) {
            "S1" -> "PUBLIC"
            "S2" -> "INTERNAL"
            "S3" -> "CONFIDENTIAL"
            "S4", "RESTRICTED" -> "SECRET"
            else -> norm
        }
        return if (mapped in CLASSIFICATION_ORDER) mapped else null
    }

    private fun clampTighterClassification(requested: String?, agentCeiling: String?): String {
        val r = normalizeClassification(requested)
        val c = normalizeClassification(agentCeiling)
        if (r == null && c == null) return "SECRET"
        if (r == null) return c!!
        if (c == null) return r
        return if (CLASSIFICATION_ORDER.indexOf(r) <= CLASSIFICATION_ORDER.indexOf(c)) r else c
    }

    private fun allowedClassificationsUpTo(maxClass: String): List<String> {
        val idx = CLASSIFICATION_ORDER.indexOf(maxClass).takeIf { it >= 0 } ?: (CLASSIFICATION_ORDER.size - 1)
        return CLASSIFICATION_ORDER.subList(0, idx + 1)
    }
}
