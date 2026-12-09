package net.uiam.authz.domain.rag

import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank

data class RagSearchFilterReq(
    val spaceUuid: String? = null,
    val subjectMembershipUuid: String? = null,
    val agentUuid: String? = null,
    val maxDataClassification: String? = null,
    val objectType: String = "document",
    val action: String = "read"
)

data class RagSearchFilterResp(
    val tenantCode: String,
    val spaceUuid: String? = null,
    val allowed: Boolean,
    val dataScope: String,
    val allowedOrgIds: List<String> = emptyList(),
    val allowedRoleCodes: List<String> = emptyList(),
    val maxClassification: String,
    val allowedClassificationLevels: List<String> = emptyList(),
    val rebacObjectIds: List<String>? = null,
    val filterPredicate: Map<String, Any?> = emptyMap()
)

data class RagDocumentCandidate(
    @field:NotBlank
    val documentId: String = "",
    val spaceUuid: String? = null,
    val ownerMembershipUuid: String? = null,
    val orgUuid: String? = null,
    val classification: String? = null,
    val allowedRoleCodes: List<String>? = null,
    val allowedMembershipUuids: List<String>? = null,
    val attributes: Map<String, Any?>? = null
)

data class RagFilterDocumentsReq(
    val spaceUuid: String? = null,
    val subjectMembershipUuid: String? = null,
    val agentUuid: String? = null,
    val maxDataClassification: String? = null,
    val objectType: String = "document",
    val action: String = "read",
    @field:Valid
    val documents: List<RagDocumentCandidate> = emptyList()
)

data class RagFilterDocumentsResp(
    val allowedDocumentIds: List<String>,
    val deniedDocumentIds: List<String>,
    val totalInput: Int,
    val totalAllowed: Int
)
