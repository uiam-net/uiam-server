package net.uiam.audit.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 分页查询审计日志查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "分页查询审计日志查询参数")
data class QueryPageQuery(

    @field:Schema(description = "租户代码", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val tenantCode: String? = null,

    @field:Schema(description = "审计类型", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val auditType: String? = null,

    @field:Schema(description = "操作类型", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val action: String? = null,

    @field:Schema(description = "操作模块", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val module: String? = null,

    @field:Schema(description = "用户ID", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val userId: String? = null,

    @field:Schema(description = "操作结果（SUCCESS/FAILURE）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val result: String? = null,

    @field:Schema(description = "关键词（匹配模块、描述、用户名）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val keyword: String? = null,

    @field:Schema(description = "开始时间（ISO 8601格式）", example = "2026-01-01T00:00:00Z", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val startTime: String? = null,

    @field:Schema(description = "结束时间（ISO 8601格式）", example = "2026-12-31T23:59:59Z", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val endTime: String? = null,

    @field:Schema(description = "页码", example = "1", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val pageNum: Int? = null,

    @field:Schema(description = "每页大小", example = "20", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val pageSize: Int? = null
)
