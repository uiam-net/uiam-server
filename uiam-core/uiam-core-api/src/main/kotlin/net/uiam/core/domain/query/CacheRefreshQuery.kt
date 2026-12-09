package net.uiam.core.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 刷新缓存查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "刷新缓存查询参数")
data class CacheRefreshQuery(

    @field:Schema(description = "配置键（可选，不传则刷新所有配置）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val key: String? = null
)
