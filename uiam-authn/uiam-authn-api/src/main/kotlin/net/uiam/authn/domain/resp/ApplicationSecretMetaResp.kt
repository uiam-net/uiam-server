package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema
import java.time.OffsetDateTime

/**
 * 密钥元数据（023）：仅 id/状态/时间，不含任何明文材料。
 */
@Schema(description = "应用密钥元数据（无明文）")
data class ApplicationSecretMetaResp(
    @field:Schema(description = "密钥标识（uuid；current = 主列当前生效密钥）")
    @field:JsonProperty("secret_id")
    val secretId: String,

    @field:Schema(description = "状态", allowableValues = ["ACTIVE", "GRACE", "REVOKED", "EXPIRED"])
    @field:JsonProperty("status")
    val status: String,

    @field:Schema(description = "创建时间")
    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime?,

    @field:Schema(description = "宽限到期时间（GRACE 专用）")
    @field:JsonProperty("expires_at")
    val expiresAt: OffsetDateTime?,

    @field:Schema(description = "最近一次认证成功时间")
    @field:JsonProperty("last_used_at")
    val lastUsedAt: OffsetDateTime?,

    @field:Schema(description = "视觉区分提示（非密钥材料）")
    @field:JsonProperty("secret_suffix")
    val secretSuffix: String?
)
