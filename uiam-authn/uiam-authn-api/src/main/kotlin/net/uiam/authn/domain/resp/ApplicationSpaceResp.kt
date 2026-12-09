package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.OffsetDateTime

/**
 * 应用-空间关联响应 DTO
 *
 * @author UIAM Team
 */
data class ApplicationSpaceResp(
    /** 关联ID */
    @field:JsonProperty("id")
    var id: String? = null,

    /** 内部主键 */
    @field:JsonIgnore
    var internalId: Long? = null,

    /** 租户ID */
    @field:JsonProperty("tenant_id")
    var tenantId: String? = null,

    @field:JsonIgnore
    var internalTenantId: Long? = null,

    /** 应用ID */
    @field:JsonProperty("application_id")
    var applicationId: String? = null,

    @field:JsonIgnore
    var internalApplicationId: Long? = null,

    /** 空间ID */
    @field:JsonProperty("space_id")
    var spaceId: String? = null,

    @field:JsonIgnore
    var internalSpaceId: Long? = null,

    /** 权限列表（JSON数组） */
    @field:JsonProperty("permissions")
    var permissions: String? = null,

    /** 授权过期时间 */
    @field:JsonProperty("expires_at")
    var expiresAt: OffsetDateTime? = null,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    var createdAt: OffsetDateTime? = null,

    /** 创建人ID */
    @field:JsonProperty("created_by")
    var createdBy: String? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
