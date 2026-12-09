package net.uiam.core.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 按类型查询空间列表查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "按类型查询空间列表查询参数")
data class TypesListQuery(
    @field:Schema(description = "类型列表", requiredMode = Schema.RequiredMode.REQUIRED)
    val types: List<String>
)
