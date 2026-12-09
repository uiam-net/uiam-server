package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * IP 黑白名单实体
 *
 * @author UIAM Team
 */
data class IpRuleEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long = 0,
    var name: String? = null,
    /** whitelist / blacklist */
    var ruleType: String = "blacklist",
    var ipOrCidr: String? = null,
    /** login / api / all */
    var scope: String = "all",
    var priority: Int = 100,
    var expireAt: OffsetDateTime? = null,
    var description: String? = null,
    var status: Int = 1,
    var createdBy: String? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedBy: String? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null
) {
    fun isActive(): Boolean = status == 1 && deletedAt == null
}
