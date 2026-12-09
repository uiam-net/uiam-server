package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * client_secret 轮换请求（integration-scenarios 023）
 */
@Schema(description = "client_secret 轮换请求（双密钥窗口：旧密钥宽限并行）")
data class ApplicationSecretRotateReq(
    @field:Schema(description = "宽限期（小时），默认 48", example = "48")
    @field:JsonProperty("grace_period_hours")
    val gracePeriodHours: Long? = null
)
