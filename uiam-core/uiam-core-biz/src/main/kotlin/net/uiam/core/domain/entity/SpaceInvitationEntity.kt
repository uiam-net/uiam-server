package net.uiam.core.domain.entity

import java.time.OffsetDateTime

data class SpaceInvitationEntity(
    var id: Long? = null,
    var uuid: String? = null,
    val spaceId: Long,
    val tenantId: Long,
    val code: String,
    val memberType: String = "staff",
    val email: String? = null,
    val maxUses: Int = 1,
    var usedCount: Int = 0,
    var status: Int = 1,
    val expiresAt: OffsetDateTime? = null,
    val createdBy: Long? = null,
    val createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null
) {
    fun isValid(): Boolean {
        if (status != 1) return false
        if (maxUses > 0 && usedCount >= maxUses) return false
        expiresAt?.let { if (OffsetDateTime.now().isAfter(it)) return false }
        return true
    }
}
