package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 系统管理员创建租户请求
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
data class TenantCreateReq(
    /**
     * 租户代码（唯一标识）
     */
    @field:NotBlank(message = "租户代码不能为空")
    @field:Size(min = 3, max = 50, message = "租户代码长度必须在3-50字符之间")
    @field:JsonProperty("code")
    var code: String,

    /**
     * 租户名称
     */
    @field:NotBlank(message = "租户名称不能为空")
    @field:Size(min = 2, max = 100, message = "租户名称长度必须在2-100字符之间")
    @field:JsonProperty("name")
    var name: String,

    /**
     * 租户类型：SYSTEM（系统）或 ENTERPRISE（企业）
     */
    @field:JsonProperty("type")
    var type: String = "ENTERPRISE",

    /**
     * 过期时间
     */
    @field:JsonProperty("expire_time")
    var expireTime: OffsetDateTime? = null,

    /**
     * 状态：0-禁用，1-启用
     */
    @field:JsonProperty("status")
    var status: Int = 1,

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
)

/**
 * 系统管理员更新租户请求
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
data class TenantUpdateReq(
    /**
     * 租户名称
     */
    @field:Size(min = 2, max = 100, message = "租户名称长度必须在2-100字符之间")
    @field:JsonProperty("name")
    var name: String? = null,

    /**
     * 过期时间
     */
    @field:JsonProperty("expire_time")
    var expireTime: OffsetDateTime? = null,

    /**
     * 状态：0-禁用，1-启用
     */
    @field:JsonProperty("status")
    var status: Int? = null,

    /**
     * 用户配额（-1表示无限制）
     */
    @field:JsonProperty("quota_users")
    var quotaUsers: Int? = null,

    /**
     * 空间配额（-1表示无限制）
     */
    @field:JsonProperty("quota_spaces")
    var quotaSpaces: Int? = null
)
