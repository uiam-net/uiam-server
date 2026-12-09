package net.uiam.authn.domain.dto

import com.fasterxml.jackson.annotation.JsonIgnore
import java.time.OffsetDateTime

data class ApiKeyItemResp(
    val id: String,
    @field:JsonIgnore
    val internalId: Long? = null,
    val name: String,
    val prefix: String,
    val preview: String,
    val status: Int,
    val roleScope: String,
    val roleIds: List<String>?,
    val lastUsedAt: OffsetDateTime?,
    val expiresAt: OffsetDateTime?,
    val createdAt: OffsetDateTime
)
