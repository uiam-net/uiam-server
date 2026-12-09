package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import java.time.OffsetDateTime

/**
 * 身份响应 DTO
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
data class IdentityResp(
    val id: String?,
    @field:JsonIgnore
    val internalId: Long? = null,
    val name: String?,
    val displayName: String?,
    val primaryEmail: String?,
    val primaryPhone: String?,
    val avatarUrl: String?,
    val status: Int?,
    val source: String?,
    val externalId: String?,
    val createdAt: OffsetDateTime?,
    val updatedAt: OffsetDateTime?
)
