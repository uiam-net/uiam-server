package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 客户端密钥重置请求
 * 
 * @author UIAM Team
 */
@Schema(description = "OAuth2客户端密钥重置请求")
data class ClientSecretResetReq(
    @field:Schema(description = "新密钥", example = "new-secret-key", required = true)
    @field:JsonProperty("new_secret")
    val newSecret: String
)
