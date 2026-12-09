package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty

import java.io.Serializable
import java.time.LocalDateTime

/**
 * 租户响应 DTO
 *
 * @author UIAM Team
 */
data class TenantResp(
    /**
     * 对外租户ID（UUID v7）
     */
    @field:JsonProperty("id")
    var id: String? = null,

    /**
     * 内部数据库主键，仅服务端内部使用
     */
    @field:JsonIgnore
    var internalId: Long? = null,

    /**
     * 租户代码（唯一标识）
     */
    @field:JsonProperty("code")
    var code: String? = null,

    /**
     * 租户名称
     */
    @field:JsonProperty("name")
    var name: String? = null,

    /**
     * 租户类型：enterprise-企业版, professional-专业版, basic-基础版
     */
    @field:JsonProperty("type")
    var type: String? = null,

    /**
     * 状态：0-禁用，1-启用
     */
    @field:JsonProperty("status")
    var status: Int? = null,

    /**
     * 过期时间
     */
    @field:JsonProperty("expire_time")
    var expireTime: LocalDateTime? = null,

    /**
     * 联系人
     */
    @field:JsonProperty("contact_name")
    var contactName: String? = null,

    /**
     * 联系电话
     */
    @field:JsonProperty("contact_phone")
    var contactPhone: String? = null,

    /**
     * 联系邮箱
     */
    @field:JsonProperty("contact_email")
    var contactEmail: String? = null,

    /**
     * 创建时间
     */
    @field:JsonProperty("created_at")
    var createdAt: LocalDateTime? = null,

    /**
     * 用户配额（-1表示无限制）
     */
    @field:JsonProperty("quota_users")
    var quotaUsers: Int = -1,

    /**
     * 空间配额（-1表示无限制）
     */
    @field:JsonProperty("quota_spaces")
    var quotaSpaces: Int = -1
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
