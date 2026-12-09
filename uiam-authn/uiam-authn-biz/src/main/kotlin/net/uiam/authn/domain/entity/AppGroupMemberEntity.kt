package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

data class AppGroupMemberEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var groupId: Long? = null,
    var appId: Long? = null,
    var sortOrder: Int = 0,
    var createdBy: Long? = null,
    var deletedBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null,
)
