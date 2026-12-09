package net.uiam.core.domain.query

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 查询用户列表查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "查询用户列表查询参数")
data class UserListQuery(
    @field:Schema(description = "页码", example = "1", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("page_num")
    val pageNum: Int? = null,

    @field:Schema(description = "每页大小", example = "20", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("page_size")
    val pageSize: Int? = null,

    @field:Schema(description = "关键词（用户名或姓名）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val keyword: String? = null,

    @field:Schema(description = "租户ID", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("tenant_id")
    val tenantId: String? = null,

    @field:Schema(description = "用户状态", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val status: Int? = null
)
