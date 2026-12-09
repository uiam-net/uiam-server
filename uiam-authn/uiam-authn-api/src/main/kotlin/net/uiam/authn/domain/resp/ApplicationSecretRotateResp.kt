package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema
import java.time.OffsetDateTime

/**
 * client_secret 轮换响应（023）：新明文一次性展示 + 旧密钥窗口到期时刻。
 */
@Schema(description = "client_secret 轮换响应（明文仅本次返回）")
data class ApplicationSecretRotateResp(
    @field:Schema(description = "新明文 client_secret（仅本次返回）")
    @field:JsonProperty("client_secret")
    val clientSecret: String,

    @field:Schema(description = "明文暴露时刻（一次性语义标记）")
    @field:JsonProperty("secret_exposed_at")
    val secretExposedAt: OffsetDateTime,

    @field:Schema(description = "旧密钥宽限窗口到期时刻（到期后旧 secret 401）")
    @field:JsonProperty("old_secret_expires_at")
    val oldSecretExpiresAt: OffsetDateTime
)
