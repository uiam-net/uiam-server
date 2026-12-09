package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 客户端注册请求
 * 
 * @author UIAM Team
 */
@Schema(description = "OAuth2客户端注册请求")
data class ClientRegisterReq(
    @field:Schema(description = "客户端ID", example = "my-client-app")
    @field:JsonProperty("client_id")
    val clientId: String,

    @field:Schema(description = "客户端名称", example = "My Client Application")
    @field:JsonProperty("client_name")
    val clientName: String,

    @field:Schema(description = "客户端类型", example = "CONFIDENTIAL", allowableValues = ["CONFIDENTIAL", "PUBLIC", "DEVICE"])
    @field:JsonProperty("client_type")
    val clientType: String = "CONFIDENTIAL",

    @field:Schema(description = "客户端密钥（机密客户端必填）", example = "my-secret-key")
    @field:JsonProperty("client_secret")
    val clientSecret: String? = null,

    @field:Schema(description = "重定向URI列表", example = "[\"http://localhost:8081/authorized\"]")
    @field:JsonProperty("redirect_uris")
    val redirectUris: Set<String> = emptySet()
)
