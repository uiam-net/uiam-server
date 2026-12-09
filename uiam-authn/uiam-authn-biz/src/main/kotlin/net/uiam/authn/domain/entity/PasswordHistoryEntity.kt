package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * 密码历史实体（记录历次密码哈希，用于密码重复校验）
 *
 * @author UIAM Team
 */
data class PasswordHistoryEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var identityId: Long? = null,
    var credentialId: Long? = null,
    var passwordHash: String? = null,
    var algorithm: String = "bcrypt",
    var changedBy: String? = null,
    var changedIp: String? = null,
    /** register / reset / change / admin_reset */
    var changeReason: String = "change",
    var createdAt: OffsetDateTime? = null
)
