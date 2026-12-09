package net.uiam.audit.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import io.swagger.v3.oas.annotations.media.Schema
import java.time.LocalDateTime

/**
 * 审计日志响应 DTO
 *
 * 转换数据库实体为前端需要的格式
 *
 * @author UIAM Team
 */
@Schema(description = "审计日志响应")
data class AuditLogResp(
    @field:Schema(description = "日志ID")
    val id: String?,

    @field:JsonIgnore
    val internalId: Long? = null,

    @field:Schema(description = "租户ID")
    val tenantId: String?,

    @field:Schema(description = "审计类型")
    val auditType: String?,

    @field:Schema(description = "操作类型（CREATE/UPDATE/DELETE/LOGIN/LOGOUT等）")
    val action: String?,

    @field:Schema(description = "操作类型别名（兼容前端）")
    val actionType: String?,

    @field:Schema(description = "操作模块")
    val module: String?,

    @field:Schema(description = "操作描述")
    val description: String?,

    @field:Schema(description = "操作人ID")
    val userId: String?,

    @field:JsonIgnore
    val internalUserId: Long? = null,

    @field:Schema(description = "操作人用户名")
    val username: String?,

    @field:Schema(description = "操作人姓名")
    val realName: String?,

    @field:Schema(description = "操作人姓名别名（兼容前端）")
    val operatorName: String?,

    @field:Schema(description = "操作主体类型：USER=人类直接操作；MACHINE=数字员工/服务账号（含委托，实际执行者为 agent）")
    val subjectType: String? = null,

    @field:Schema(description = "名义人用户ID（仅委托操作有值：agent 代表该用户执行）")
    val onBehalfOfUserId: String? = null,

    @field:JsonIgnore
    val internalOnBehalfOfId: Long? = null,

    @field:Schema(description = "名义人用户名（仅委托操作有值）")
    val onBehalfOfName: String? = null,

    @field:Schema(description = "委托链 JSON（RFC 8693 act 嵌套，多跳时为完整链）")
    val actChain: String? = null,

    @field:Schema(description = "目标对象类型")
    val targetType: String?,

    @field:Schema(description = "目标对象ID")
    val targetId: String?,

    @field:JsonIgnore
    val internalTargetId: Long? = null,

    @field:Schema(description = "目标对象名称")
    val targetName: String?,

    @field:Schema(description = "请求URL")
    val requestUrl: String?,

    @field:Schema(description = "请求路径别名（兼容前端）")
    val path: String?,

    @field:Schema(description = "请求方法")
    val requestMethod: String?,

    @field:Schema(description = "请求方法别名（兼容前端）")
    val method: String?,

    @field:Schema(description = "请求参数")
    val requestParams: String?,

    @field:Schema(description = "请求参数别名（兼容前端）")
    val params: String?,

    @field:Schema(description = "请求体")
    val requestBody: String?,

    @field:Schema(description = "客户端IP")
    val clientIp: String?,

    @field:Schema(description = "客户端IP别名（兼容前端）")
    val ipAddress: String?,

    @field:Schema(description = "User-Agent")
    val userAgent: String?,

    @field:Schema(description = "操作结果（SUCCESS/FAILURE）")
    val result: String?,

    @field:Schema(description = "状态码")
    val statusCode: Int?,

    @field:Schema(description = "错误信息")
    val errorMessage: String?,

    @field:Schema(description = "耗时（毫秒）")
    val duration: Long?,

    @field:Schema(description = "风险等级")
    val riskLevel: String?,

    @field:Schema(description = "追踪ID")
    val traceId: String?,

    @field:Schema(description = "设备类型")
    val deviceType: String? = null,

    @field:Schema(description = "浏览器名称")
    val browserName: String? = null,

    @field:Schema(description = "操作系统名称")
    val osName: String? = null,

    @field:Schema(description = "地理位置")
    val location: String? = null,

    @field:Schema(description = "创建时间")
    val createdAt: LocalDateTime?
)

/**
 * 审计日志统计响应
 */
@Schema(description = "审计日志统计响应")
data class AuditLogStatsResp(
    @field:Schema(description = "总日志数")
    val totalLogs: Long,

    @field:Schema(description = "成功日志数")
    val successLogs: Long,

    @field:Schema(description = "失败日志数")
    val failureLogs: Long,

    @field:Schema(description = "今日日志数")
    val todayLogs: Long,

    @field:Schema(description = "平均耗时（毫秒）")
    val avgDuration: Long
)
