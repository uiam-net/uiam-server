package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 签发 RFC 7591 初始访问令牌请求（S091，管理端 /admv1/registration-tokens）
 *
 * 令牌归属当前管理员租户；动态注册产出的应用归属同一租户。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
@Schema(description = "签发 RFC 7591 初始访问令牌（动态客户端注册用）")
data class RegistrationTokenIssueReq(
    @field:Schema(description = "令牌用途标签", example = "示例应用接入")
    @field:NotBlank(message = "令牌标签不能为空")
    @field:Size(max = 100, message = "令牌标签长度不能超过100个字符")
    @field:JsonProperty("name")
    val name: String,

    @field:Schema(description = "最大使用次数（-1=不限；默认 10）", example = "10")
    @field:JsonProperty("max_uses")
    val maxUses: Int? = null,

    @field:Schema(description = "有效期小时数（默认 24）", example = "24")
    @field:JsonProperty("ttl_hours")
    val ttlHours: Int? = null,

    @field:Schema(
        description = "允许申请的 scope 白名单（JSON 数组；空=平台默认集 openid/profile/email/offline_access）",
        example = "[\"openid\", \"profile\", \"email\", \"offline_access\"]"
    )
    @field:JsonProperty("allowed_scopes")
    val allowedScopes: List<String> = emptyList()
)
