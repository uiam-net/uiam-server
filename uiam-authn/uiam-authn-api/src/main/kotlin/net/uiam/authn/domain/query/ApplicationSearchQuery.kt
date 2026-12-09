package net.uiam.authn.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 应用搜索查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "应用搜索查询参数")
data class ApplicationSearchQuery(
    @field:Schema(description = "页码", example = "1", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val pageNum: Int? = null,

    @field:Schema(description = "每页大小", example = "20", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val pageSize: Int? = null
)
