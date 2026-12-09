package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 租户管理员创建用户请求
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
data class UserCreateReq(
    /** 用户名 */
    @field:NotBlank(message = "用户名不能为空")
    @field:Size(min = 3, max = 50, message = "用户名长度必须在3-50字符之间")
    @field:JsonProperty("username")
    val username: String,

    /** 密码 */
    @field:NotBlank(message = "密码不能为空")
    @field:Size(min = 6, max = 100, message = "密码长度必须在6-100字符之间")
    @field:JsonProperty("password")
    val password: String,

    /** 姓名 */
    @field:NotBlank(message = "姓名不能为空")
    @field:JsonProperty("real_name")
    val realName: String,

    /** 邮箱 */
    @field:JsonProperty("email")
    val email: String? = null,

    /** 手机号 */
    @field:JsonProperty("phone")
    val phone: String? = null,

    /** 角色ID列表 */
    @field:JsonProperty("role_ids")
    val roleIds: List<String>? = null,

    /** 空间ID（可选，用于指定用户所属空间） */
    @field:JsonProperty("space_id")
    val spaceId: String? = null,

    /** 扩展属性值（fieldUuid → 值；null/""/空数组 = 不写/删除语义由服务端判定） */
    @field:JsonProperty("custom_fields")
    val customFields: Map<String, Any?>? = null
)
