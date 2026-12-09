package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 租户管理员更新用户请求
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
data class UserUpdateReq(
    /** 姓名 */
    @field:JsonProperty("real_name")
    val realName: String? = null,

    /** 邮箱 */
    @field:JsonProperty("email")
    val email: String? = null,

    /** 手机号 */
    @field:JsonProperty("phone")
    val phone: String? = null,

    /** 状态：0-禁用，1-启用 */
    @field:JsonProperty("status")
    val status: Int? = null,

    /** 扩展属性值（fieldUuid → 值；null = 本次不改扩展属性） */
    @field:JsonProperty("custom_fields")
    val customFields: Map<String, Any?>? = null
)
