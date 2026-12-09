package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.metadata.attribute.domain.resp.AttributeValueResp
import java.io.Serializable
import java.time.LocalDateTime

/**
 * 用户响应 DTO
 *
 * @author UIAM Team
 */
data class UserResp(
    /**
     * 对外用户ID（UUID v7）
     */
    @field:JsonProperty("id")
    var id: String? = null,

    /**
     * 内部数据库主键，仅服务端内部使用
     */
    @field:JsonIgnore
    var internalId: Long? = null,

    /**
     * 对外租户ID（UUID v7）
     */
    @field:JsonProperty("tenant_id")
    var tenantId: String? = null,

    /**
     * 内部租户主键，仅服务端内部使用
     */
    @field:JsonIgnore
    var internalTenantId: Long? = null,

    /**
     * 用户名
     */
    @field:JsonProperty("username")
    var username: String? = null,

    /**
     * 昵称
     */
    @field:JsonProperty("nickname")
    var nickname: String? = null,

    /**
     * 真实姓名
     */
    @field:JsonProperty("real_name")
    var realName: String? = null,

    /**
     * 手机号
     */
    @field:JsonProperty("mobile")
    var mobile: String? = null,

    /**
     * 邮箱
     */
    @field:JsonProperty("email")
    var email: String? = null,

    /**
     * 头像URL
     */
    @field:JsonProperty("avatar")
    var avatar: String? = null,

    /**
     * 性别：0-未知，1-男，2-女
     */
    @field:JsonProperty("gender")
    var gender: Int? = null,

    /**
     * 状态：0-禁用，1-启用
     */
    @field:JsonProperty("status")
    var status: Int? = null,

    /**
     * 是否锁定：0-未锁定，1-已锁定
     */
    @field:JsonProperty("locked")
    var locked: Int? = null,

    /**
     * 最后登录时间
     */
    @field:JsonProperty("last_login_time")
    var lastLoginTime: LocalDateTime? = null,

    /**
     * 最后登录IP
     */
    @field:JsonProperty("last_login_ip")
    var lastLoginIp: String? = null,

    /**
     * 创建时间
     */
    @field:JsonProperty("created_at")
    var createdAt: LocalDateTime? = null,

    /**
     * 成员主体类型（STANDARD / ADMIN / EXTERNAL / SERVICE_ACCOUNT / AGENT）
     */
    @field:JsonProperty("member_type")
    var memberType: String? = null,

    /**
     * 外部系统主键（接入方幂等键；资源方侧 = identity uuid，批量回配/对账锚）
     */
    @field:JsonProperty("external_id")
    var externalId: String? = null,

    /**
     * 扩展属性值（空间级列表回填；租户级列表不回填，默认 null）
     */
    @field:JsonProperty("custom_fields")
    var customFields: List<AttributeValueResp>? = null,

    /**
     * 所属组织 uuid 集（服务端内部回填，数据权限 DEPT/CUSTOM 行过滤用；不出网）
     */
    @field:JsonIgnore
    var internalOrgUuids: List<String>? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
