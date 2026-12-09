package net.uiam.authn.domain.resp

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 客户端注册响应
 * 
 * @author UIAM Team
 */
@Schema(description = "OAuth2客户端注册响应")
data class ClientRegistrationResp(
    @field:Schema(description = "客户端记录ID")
    val id: String,

    @field:Schema(description = "客户端ID")
    val clientId: String,

    @field:Schema(description = "客户端名称")
    val clientName: String,

    @field:Schema(description = "客户端认证方法列表")
    val clientAuthenticationMethods: List<String>,

    @field:Schema(description = "授权类型列表")
    val authorizationGrantTypes: List<String>,

    @field:Schema(description = "重定向URI列表")
    val redirectUris: List<String>,

    @field:Schema(description = "授权范围列表")
    val scopes: List<String>
)
