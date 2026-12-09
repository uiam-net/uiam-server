package net.uiam.core.domain.query

import net.uiam.core.domain.enums.TenantStatusEnum
import io.swagger.v3.oas.annotations.media.Schema
import java.time.OffsetDateTime

/**
 * 租户查询条件
 *
 * 支持多条件组合查询租户：
 * - 关键词搜索（名称或代码）
 * - 标签过滤
 * - 状态过滤
 * - 时间范围过滤
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
@Schema(description = "租户查询条件")
data class TenantQuery(
    @field:Schema(description = "关键词搜索（名称或代码模糊匹配）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val keyword: String? = null,

    @field:Schema(description = "标签列表（OR 查询）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val tags: List<String>? = null,

    @field:Schema(description = "租户状态", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val status: TenantStatusEnum? = null,

    @field:Schema(description = "是否过期", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val isExpired: Boolean? = null,

    @field:Schema(description = "过期时间起始（在此之后过期）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val expireAfter: OffsetDateTime? = null,

    @field:Schema(description = "过期时间结束（在此之前过期）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val expireBefore: OffsetDateTime? = null,

    @field:Schema(description = "创建时间起始", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val createdAfter: OffsetDateTime? = null,

    @field:Schema(description = "创建时间结束", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val createdBefore: OffsetDateTime? = null,

    @field:Schema(description = "页码（从 1 开始）", example = "1", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val pageNum: Int = 1,

    @field:Schema(description = "每页大小", example = "20", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val pageSize: Int = 20
) {
    /**
     * 构建查询条件的可读描述
     */
    fun toDescription(): String {
        val conditions = mutableListOf<String>()

        if (!keyword.isNullOrBlank()) {
            conditions.add("关键词: $keyword")
        }

        if (!tags.isNullOrEmpty()) {
            conditions.add("标签: ${tags.joinToString(",")}")
        }

        if (status != null) {
            conditions.add("状态: $status")
        }

        if (isExpired != null) {
            conditions.add("是否过期: $isExpired")
        }

        if (expireAfter != null || expireBefore != null) {
            conditions.add("过期时间: ${expireAfter?.toString() ?: "..."} ~ ${expireBefore?.toString() ?: "..."}")
        }

        if (createdAfter != null || createdBefore != null) {
            conditions.add("创建时间: ${createdAfter?.toString() ?: "..."} ~ ${createdBefore?.toString() ?: "..."}")
        }

        return if (conditions.isEmpty()) {
            "所有租户"
        } else {
            conditions.joinToString("; ")
        }
    }
}
