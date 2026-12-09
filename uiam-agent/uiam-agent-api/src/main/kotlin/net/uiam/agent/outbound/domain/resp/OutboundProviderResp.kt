package net.uiam.agent.outbound.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import java.time.OffsetDateTime

data class OutboundProviderResp(
    val id: String? = null,
    @field:JsonIgnore
    val internalId: Long? = null,
    val code: String? = null,
    val displayName: String? = null,
    val description: String? = null,
    val providerType: String? = null,
    val grantIsolationMode: String? = null,
    val authorizationUrl: String? = null,
    val tokenUrl: String? = null,
    val revocationUrl: String? = null,
    val clientId: String? = null,
    val hasClientSecret: Boolean = false,
    val defaultScopes: List<String>? = null,
    val allowedRedirectUris: List<String>? = null,
    val targetAudience: String? = null,
    val pkceEnabled: Boolean = true,
    val extraParams: Map<String, Any?>? = null,
    val status: Int? = null,
    val createdAt: OffsetDateTime? = null,
    val updatedAt: OffsetDateTime? = null
)
