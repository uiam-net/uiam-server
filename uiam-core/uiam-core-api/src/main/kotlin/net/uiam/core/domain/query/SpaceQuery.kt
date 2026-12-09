package net.uiam.core.domain.query

import net.uiam.core.domain.enums.SpaceStatusEnum
import io.swagger.v3.oas.annotations.media.Schema
import java.time.OffsetDateTime

/**
 * 空间查询条件
 *
 * 支持多条件组合查询空间：
 * - 租户ID（必填）
 * - 关键词搜索（名称或代码）
 * - 类型过滤
 * - 所有者过滤
 * - 状态过滤
 * - 时间范围过滤
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
@Schema(description = "空间查询条件")
data class SpaceQuery(
    @field:Schema(description = "租户ID（必填）", requiredMode = Schema.RequiredMode.REQUIRED)
    val tenantId: String,

    @field:Schema(description = "关键词搜索（名称或代码模糊匹配）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val keyword: String? = null,

    @field:Schema(description = "类型列表（OR 查询）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val types: List<String>? = null,

    @field:Schema(description = "所有者ID", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val ownerId: String? = null,

    @field:Schema(description = "空间状态", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val status: SpaceStatusEnum? = null,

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

        conditions.add("租户: $tenantId")

        if (!keyword.isNullOrBlank()) {
            conditions.add("关键词: $keyword")
        }

        if (!types.isNullOrEmpty()) {
            conditions.add("类型: ${types.joinToString(",")}")
        }

        if (ownerId != null) {
            conditions.add("所有者: $ownerId")
        }

        if (status != null) {
            conditions.add("状态: $status")
        }

        if (createdAfter != null || createdBefore != null) {
            conditions.add("创建时间: ${createdAfter?.toString() ?: "..."} ~ ${createdBefore?.toString() ?: "..."}")
        }

        return conditions.joinToString("; ")
    }
}
