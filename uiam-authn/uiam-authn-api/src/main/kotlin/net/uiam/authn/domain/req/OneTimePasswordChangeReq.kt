package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 一次性密码改密请求（D6）。
 *
 * `POST /v1/user/password/one-time/change`（未登录可调用）：持有 HR 签发的一次性
 * 密码的员工用它设置自己的正式密码；成功后标记清除（D7），即刻可用新密码登录。
 *
 * `tenant_code` 在 wire 上可选：托管登录页只在表单收集到租户码时才携带。
 * 缺省时按 identifier 解析成员（与账密登录无租户标识的跨租户候选发现同口径）——
 * 恰一个候选 → 继续；多租户同名 → 400 validation_error（detail 要求补 tenant_code）；
 * 无候选 → invalid_credentials（防枚举）。wire 键名随全局 SNAKE_CASE 策略。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class OneTimePasswordChangeReq(
    /** 租户代码（可选；缺省时按 identifier 跨租户解析成员） */
    @field:JsonProperty("tenant_code")
    val tenantCode: String? = null,

    /** 登录标识（用户名 / 邮箱 / 手机号） */
    @field:NotBlank(message = "登录标识不能为空")
    val identifier: String,

    /** HR 签发的一次性密码 */
    @field:NotBlank(message = "一次性密码不能为空")
    @field:JsonProperty("one_time_password")
    val oneTimePassword: String,

    /** 新密码 */
    @field:NotBlank(message = "新密码不能为空")
    @field:Size(min = 6, max = 128, message = "密码长度必须在6-128个字符之间")
    @field:JsonProperty("new_password")
    val newPassword: String,
) : Serializable {

    companion object {
        private const val serialVersionUID = 1L
    }
}
