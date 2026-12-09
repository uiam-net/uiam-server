package net.uiam.protocol.oidc.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * OAuth2 授权端点查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "OAuth2 授权端点查询参数")
data class AuthorizeEndpointQuery(
    @field:Schema(description = "所有参数映射", requiredMode = Schema.RequiredMode.REQUIRED)
    val params: Map<String, String>
)
