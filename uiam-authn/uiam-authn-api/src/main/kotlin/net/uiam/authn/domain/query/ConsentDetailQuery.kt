package net.uiam.authn.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 授权同意详情查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "授权同意详情查询参数")
data class ConsentDetailQuery(
    @field:Schema(description = "客户端ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val clientId: String,

    @field:Schema(description = "权限范围", requiredMode = Schema.RequiredMode.REQUIRED)
    val scope: String,

    @field:Schema(description = "状态参数", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val state: String? = null
)
