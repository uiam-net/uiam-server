package net.uiam.authn.domain.entity

import net.uiam.authn.domain.enums.AppPolicyEffect
import net.uiam.authn.domain.enums.AppPolicySubjectType
import java.time.OffsetDateTime

data class AppAccessPolicyEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var appId: Long? = null,
    var spaceId: Long? = null,
    var subjectType: AppPolicySubjectType? = null,
    var subjectId: Long? = null,
    var effect: AppPolicyEffect = AppPolicyEffect.ALLOW,
    var sourceType: String = "DIRECT",
    var expiresAt: OffsetDateTime? = null,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var deletedBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null,
) {
    fun isExpired(now: OffsetDateTime = OffsetDateTime.now()): Boolean =
        expiresAt != null && expiresAt!!.isBefore(now)
}
