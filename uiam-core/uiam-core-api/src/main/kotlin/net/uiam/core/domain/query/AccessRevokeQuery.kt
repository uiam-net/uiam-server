package net.uiam.core.domain.query

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 吊销访问查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "吊销访问查询参数")
data class AccessRevokeQuery(
    @field:JsonProperty("application_id")
    @field:Schema(description = "应用ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val applicationId: String,

    @field:JsonProperty("space_id")
    @field:Schema(description = "空间ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val spaceId: String
)
