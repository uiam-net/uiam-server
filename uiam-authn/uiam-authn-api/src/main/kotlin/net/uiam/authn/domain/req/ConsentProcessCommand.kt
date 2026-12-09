package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonAlias
import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 授权同意处理命令
 *
 * @author UIAM Team
 */
@Schema(description = "授权同意处理命令")
data class ConsentProcessCommand(
    @field:Schema(description = "客户端ID", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:JsonProperty("client_id")
    @field:JsonAlias("clientId")
    val clientId: String,

    @field:Schema(description = "状态参数", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("state")
    val state: String? = null,

    @field:Schema(description = "权限范围", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("scope")
    val scope: String? = null,

    @field:Schema(description = "用户操作（approve/deny）", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:JsonProperty("action")
    val action: String,

    @field:Schema(description = "回调地址", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("redirect_uri")
    @field:JsonAlias("redirectUri")
    val redirectUri: String? = null
)
