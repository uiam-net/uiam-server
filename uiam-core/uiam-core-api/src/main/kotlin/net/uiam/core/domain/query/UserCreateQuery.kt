package net.uiam.core.domain.query

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 创建用户查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "创建用户查询参数")
data class UserCreateQuery(
    @field:JsonProperty("tenant_id")
    @field:Schema(description = "租户ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val tenantId: String
)
