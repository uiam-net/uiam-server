package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 存量用户批量导入请求（迁移期专用）
 *
 * 供外部系统（如业务应用）把存量账号批量落成 uiam membership：
 * external_id = 外部系统主键（如业务应用 staffId 字符串化），是幂等键与运行期对照键。
 *
 * @author UIAM Team
 * @since 2026-09-02
 */
data class UserBatchImportReq(
    /** 用户名（租户内唯一） */
    @field:NotBlank(message = "用户名不能为空")
    @field:Size(min = 3, max = 50, message = "用户名长度必须在3-50字符之间")
    @field:JsonProperty("username")
    val username: String,

    /** 外部系统主键（幂等键；同一租户内唯一） */
    @field:NotBlank(message = "external_id 不能为空")
    @field:Size(max = 255, message = "external_id 长度不能超过255字符")
    @field:JsonProperty("external_id")
    val externalId: String,

    /** 显示名称 */
    @field:JsonProperty("display_name")
    val displayName: String? = null,

    /** 邮箱（租户内唯一，可选） */
    @field:JsonProperty("email")
    val email: String? = null,

    /** 手机号（租户内唯一，可选） */
    @field:JsonProperty("phone")
    val phone: String? = null,

    /** 成员类型，默认 STANDARD */
    @field:JsonProperty("member_type")
    val memberType: String? = null,

    /** 初始密码（可选；提供时为成员创建密码凭证） */
    @field:JsonProperty("password")
    val password: String? = null
)

/**
 * 批量导入请求体（数组）
 */
data class UserBatchImportListReq(
    @field:Valid
    @field:JsonProperty("users")
    val users: List<UserBatchImportReq>
)
