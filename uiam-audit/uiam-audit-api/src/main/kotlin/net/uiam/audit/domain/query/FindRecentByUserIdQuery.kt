package net.uiam.audit.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 查询用户最近审计日志查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "查询用户最近审计日志查询参数")
data class FindRecentByUserIdQuery(

    @field:Schema(description = "限制数量", example = "10", requiredMode = Schema.RequiredMode.REQUIRED)
    val limit: Int
)
