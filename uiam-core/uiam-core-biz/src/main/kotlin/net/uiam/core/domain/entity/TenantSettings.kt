package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 租户设置实体
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
data class TenantSettings(
    var id: Long? = null,

    var uuid: String? = null,

    var tenantId: Long,

    var logoUrl: String? = null,

    var description: String? = null,

    var maxUsers: Int = 100,

    var maxSpaces: Int = 10,

    var passwordPolicy: String? = null,

    var mfaEnabled: Boolean = false,

    var mfaType: String? = null,

    var notificationEnabled: Boolean = true,

    var notificationEmail: String? = null,

    var createdBy: Long? = null,

    var createdAt: OffsetDateTime? = null,

    var updatedBy: Long? = null,

    var updatedAt: OffsetDateTime? = null
)
