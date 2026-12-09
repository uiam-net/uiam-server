package net.uiam.authn.domain.dto

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank

/**
 * API Key 内省请求
 *
 * @author UIAM Team
 */
data class IntrospectApiKeyReq(

    /** 待验证的 API Key */
    @field:NotBlank(message = "api_key 不能为空")
    @JsonProperty("api_key")
    val apiKey: String
)
