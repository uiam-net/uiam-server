package net.uiam.audit.domain.entity

import java.time.LocalDateTime

/**
 * 审计日志实体
 *
 * 记录系统中的各种操作行为，包括：
 * - 用户登录/登出
 * - 数据增删改操作
 * - 权限变更
 * - 系统配置修改
 *
 * @author UIAM Team
 */
data class AuditLogEntity(
    /**
     * 主键 ID
     */
    var id: Long? = null,

    /**
     * 全局唯一标识
     */
    var uuid: String? = null,

    /**
     * 租户编码
     */
    var tenantCode: String? = null,

    /**
     * 审计类型
     * @see net.uiam.audit.domain.enums.AuditTypeEnum
     */
    var auditType: String? = null,

    /**
     * 操作类型（CREATE, UPDATE, DELETE, LOGIN, LOGOUT, etc.）
     */
    var action: String? = null,

    /**
     * 操作模块
     */
    var module: String? = null,

    /**
     * 操作描述
     */
    var description: String? = null,

    /**
     * 操作用户 ID
     */
    var userId: Long? = null,

    /**
     * 操作用户名
     */
    var username: String? = null,

    /**
     * 操作用户真实姓名
     */
    var realName: String? = null,

    /**
     * 操作主体类型：USER=人类直接操作；MACHINE=数字员工/服务账号执行（委托 token 时实际执行者为 agent）
     */
    var subjectType: String? = null,

    /**
     * 名义人 membership 内部 ID（仅委托 token 有值：agent 代表该用户操作）
     */
    var onBehalfOfId: Long? = null,

    /**
     * 名义人用户名（委托 token 的 sub）
     */
    var onBehalfOfName: String? = null,

    /**
     * 委托链 JSON（RFC 8693 act 嵌套，agent3→agent2→agent1→user 完整链）
     */
    var actChain: String? = null,

    /**
     * 目标对象类型（如：User, Role, Permission）
     */
    var targetType: String? = null,

    /**
     * 目标对象 ID
     */
    var targetId: Long? = null,

    /**
     * 目标对象名称
     */
    var targetName: String? = null,

    /**
     * 请求 URL
     */
    var requestUrl: String? = null,

    /**
     * 请求方法（GET, POST, PUT, DELETE）
     */
    var requestMethod: String? = null,

    /**
     * 请求参数（JSON 格式）
     */
    var requestParams: String? = null,

    /**
     * 请求体（JSON 格式，敏感信息脱敏）
     */
    var requestBody: String? = null,

    /**
     * 响应状态码
     */
    var responseCode: Int? = null,

    /**
     * 响应消息
     */
    var responseMessage: String? = null,

    /**
     * 操作前数据（JSON 格式）
     */
    var beforeData: String? = null,

    /**
     * 操作后数据（JSON 格式）
     */
    var afterData: String? = null,

    /**
     * 变更字段（JSON 数组）
     */
    var changedFields: String? = null,

    /**
     * 客户端 IP 地址
     */
    var clientIp: String? = null,

    /**
     * 用户代理（浏览器信息）
     */
    var userAgent: String? = null,

    /**
     * 设备类型（PC, Mobile, Tablet）
     */
    var deviceType: String? = null,

    /**
     * 操作系统
     */
    var osName: String? = null,

    /**
     * 浏览器名称
     */
    var browserName: String? = null,

    /**
     * 地理位置（省市）
     */
    var location: String? = null,

    /**
     * 操作结果（SUCCESS, FAILURE）
     */
    var result: String? = null,

    /**
     * 错误信息（操作失败时记录）
     */
    var errorMessage: String? = null,

    /**
     * 执行耗时（毫秒）
     */
    var duration: Long? = null,

    /**
     * 风险等级（LOW, MEDIUM, HIGH, CRITICAL）
     */
    var riskLevel: String? = null,

    /**
     * 会话 ID
     */
    var sessionId: String? = null,

    /**
     * 请求追踪 ID
     */
    var traceId: String? = null,

    /**
     * 创建时间
     */
    var createdAt: LocalDateTime? = null,

    /**
     * 备注
     */
    var remark: String? = null
)
