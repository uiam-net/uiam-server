package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import java.time.OffsetDateTime

/**
 * 岗位账号转移记录响应 DTO
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
data class AccountTransferResp(
    val id: String?,
    @field:JsonIgnore
    val internalId: Long? = null,
    val membershipId: String?,
    @field:JsonIgnore
    val internalMembershipId: Long? = null,
    val fromIdentityId: String?,
    @field:JsonIgnore
    val internalFromIdentityId: Long? = null,
    val toIdentityId: String?,
    @field:JsonIgnore
    val internalToIdentityId: Long? = null,
    val fromIdentityName: String?,
    val toIdentityName: String?,
    val transferReason: String?,
    val operatedBy: String?,
    @field:JsonIgnore
    val internalOperatedBy: Long? = null,
    val createdAt: OffsetDateTime?
)
