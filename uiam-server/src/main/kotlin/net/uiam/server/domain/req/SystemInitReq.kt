package net.uiam.server.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size

/**
 * 系统初始化请求
 *
 * 首次启动系统时调用，初始化系统租户、超级管理员、默认配置等
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
data class SystemInitReq(
    /**
     * 管理员用户名
     */
    @field:NotBlank(message = "管理员用户名不能为空")
    @field:Size(min = 3, max = 50, message = "用户名长度必须在3-50之间")
    @field:Pattern(regexp = "^[a-zA-Z0-9_-]+$", message = "用户名只能包含字母、数字、下划线和连字符")
    @field:JsonProperty("admin_username")
    val adminUsername: String,

    /**
     * 管理员密码
     */
    @field:NotBlank(message = "管理员密码不能为空")
    @field:Size(min = 8, max = 100, message = "密码长度必须在8-100之间")
    @field:JsonProperty("admin_password")
    val adminPassword: String,

    /**
     * 管理员邮箱
     */
    @field:NotBlank(message = "管理员邮箱不能为空")
    @field:Size(max = 100, message = "邮箱长度不能超过100字符")
    @field:Pattern(regexp = "^[A-Za-z0-9+_.-]+@(.+)$", message = "邮箱格式不正确")
    @field:JsonProperty("admin_email")
    val adminEmail: String,

    /**
     * 管理员姓名（可选）
     */
    @field:Size(max = 50, message = "姓名长度不能超过50字符")
    @field:JsonProperty("admin_name")
    val adminName: String? = null,

    /**
     * 系统名称（可选）
     */
    @field:Size(max = 100, message = "系统名称长度不能超过100字符")
    @field:JsonProperty("system_name")
    val systemName: String? = null,

    /**
     * 强制重新初始化（危险操作，仅开发环境）
     * 为 true 时会清除现有数据重新初始化
     */
    @field:JsonProperty("force")
    val force: Boolean = false
) {
    companion object {
        private const val serialVersionUID = 1L
    }
}
