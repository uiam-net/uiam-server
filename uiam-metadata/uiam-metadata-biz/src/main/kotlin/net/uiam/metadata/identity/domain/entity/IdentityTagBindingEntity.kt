package net.uiam.metadata.identity.domain.entity

import java.time.OffsetDateTime

/**
 * 述人标签绑定行（identity_tag_bindings）：活跃行 = unboundAt 为 null，
 * 撤标留史不删行；source 分桶，replaceBySource 桶内整组替换。
 */
data class IdentityTagBindingEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long? = null,
    var identityId: Long? = null,
    var termId: Long? = null,
    var source: String? = null,
    var boundAt: OffsetDateTime? = null,
    var unboundAt: OffsetDateTime? = null,
)
