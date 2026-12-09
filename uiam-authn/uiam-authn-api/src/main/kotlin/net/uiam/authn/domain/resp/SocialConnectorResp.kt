package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.OffsetDateTime

/**
 * 连接器响应 DTO (社交登录/SSO)
 *
 * @author UIAM Team
 */
data class SocialConnectorResp(
    /** 连接器ID */
    @field:JsonProperty("id")
    var id: String? = null,

    /** 租户ID */
    @field:JsonProperty("tenant_id")
    var tenantId: String? = null,

    /** 连接器类型 */
    @field:JsonProperty("type")
    var type: String? = null,

    /** 连接器名称 */
    @field:JsonProperty("name")
    var name: String? = null,

    /** 连接器描述 */
    @field:JsonProperty("description")
    var description: String? = null,

    /** 连接器配置（JSON） */
    @field:JsonProperty("config")
    var config: String? = null,

    /** 是否启用 */
    @field:JsonProperty("enabled")
    var enabled: Boolean? = null,

    /** 更新人ID */
    @field:JsonProperty("updated_by")
    var updatedBy: String? = null,

    /** 更新时间 */
    @field:JsonProperty("updated_at")
    var updatedAt: OffsetDateTime? = null,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    var createdAt: OffsetDateTime? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
