package net.uiam.core.domain.entity

import net.uiam.core.domain.model.TenantDomain
import java.time.LocalDateTime

/**
 * 租户自定义域名实体
 *
 * @author UIAM Team
 * @since 2026-02-10
 */
data class TenantDomainEntity(
    /**
     * 主键ID
     */
    var id: Long? = null,

    /**
     * 全局唯一标识
     */
    var uuid: String? = null,

    /**
     * 租户ID
     */
    var tenantId: Long? = null,

    /**
     * 自定义域名
     */
    var domain: String? = null,

    /**
     * 是否已验证域名所有权
     */
    var verified: Int = 0,

    /**
     * 是否启用SSL
     */
    var sslEnabled: Int = 0,

    /**
     * SSL证书内容
     */
    var sslCert: String? = null,

    /**
     * SSL私钥内容
     */
    var sslKey: String? = null,

    /**
     * 创建时间
     */
    var createdAt: LocalDateTime? = null,

    /**
     * 更新时间
     */
    var updatedAt: LocalDateTime? = null,

    /**
     * 创建人
     */
    var createdBy: Long? = null,

    /**
     * 更新人
     */
    var updatedBy: Long? = null,

    /**
     * 删除时间
     */
    var deletedAt: LocalDateTime? = null
) {
    /**
     * 判断是否启用
     */
    fun isActive(): Boolean = deletedAt == null

    /**
     * 判断是否已删除
     */
    fun isDeleted(): Boolean = deletedAt != null

    /**
     * 转换为领域对象
     */
    fun toDomain(): TenantDomain {
        return TenantDomain(
            id = id?.toString() ?: "",
            tenantId = tenantId?.toString() ?: "",
            domain = domain ?: "",
            verified = verified == 1,
            sslEnabled = sslEnabled == 1,
            sslCert = sslCert,
            sslKey = sslKey,
            createdAt = createdAt ?: LocalDateTime.now(),
            updatedAt = updatedAt ?: LocalDateTime.now(),
            createdBy = createdBy?.toString(),
            updatedBy = updatedBy?.toString(),
        )
    }
}
