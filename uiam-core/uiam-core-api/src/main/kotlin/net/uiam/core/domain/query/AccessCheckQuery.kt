package net.uiam.core.domain.query

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 检查访问权限查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "检查访问权限查询参数")
data class AccessCheckQuery(
    @field:JsonProperty("application_id")
    @field:Schema(description = "应用ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val applicationId: String,

    @field:JsonProperty("space_id")
    @field:Schema(description = "空间ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val spaceId: String
)
