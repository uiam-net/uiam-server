package net.uiam.authn.domain.query

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 用户端应用面板查询参数。
 *
 * 列出当前用户在 tenant+space 下可见的应用。可选按分组、关键字过滤，
 * `limit` 用于 Dashboard 常用应用（取前 N，不分页）。
 *
 * @author UIAM Team
 */
@Schema(description = "用户端应用面板查询参数")
data class UserApplicationQuery(

    @field:Schema(description = "分组 uuid（按应用分组过滤）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("groupId")
    val groupId: String? = null,

    @field:Schema(description = "关键字（应用名称模糊匹配）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("keyword")
    val keyword: String? = null,

    @field:Schema(description = "页码", example = "1", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("pageNum")
    val pageNum: Long? = 1L,

    @field:Schema(description = "每页大小", example = "20", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("pageSize")
    val pageSize: Long? = 20L,

    @field:Schema(description = "Dashboard 常用应用：取前 N 条（不分页）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("limit")
    val limit: Long? = null,
)
