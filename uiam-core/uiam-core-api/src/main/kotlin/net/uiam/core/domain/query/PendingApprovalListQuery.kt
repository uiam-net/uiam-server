package net.uiam.core.domain.query

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 查询待审批应用列表查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "查询待审批应用列表查询参数")
data class PendingApprovalListQuery(
    @field:Schema(description = "页码", example = "1", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("page_num")
    val pageNum: Int? = null,

    @field:Schema(description = "每页大小", example = "20", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("page_size")
    val pageSize: Int? = null
)
