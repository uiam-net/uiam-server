package net.uiam.agent.outbound.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import java.time.OffsetDateTime

data class OutboundGrantResp(
    val id: String? = null,
    @field:JsonIgnore
    val internalId: Long? = null,
    val providerCode: String? = null,
    val providerDisplayName: String? = null,
    val membershipUuid: String? = null,
    @field:JsonIgnore
    val internalMembershipId: Long? = null,
    val agentUuid: String? = null,
    @field:JsonIgnore
    val internalAgentId: Long? = null,
    val tokenType: String? = null,
    val grantedScopes: List<String>? = null,
    val expiresAt: OffsetDateTime? = null,
    val externalAccountId: String? = null,
    val status: String? = null,
    val lastRefreshedAt: OffsetDateTime? = null,
    val lastUsedAt: OffsetDateTime? = null,
    val createdAt: OffsetDateTime? = null
)
