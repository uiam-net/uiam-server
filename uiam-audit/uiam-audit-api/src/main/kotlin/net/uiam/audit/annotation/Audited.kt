package net.uiam.audit.annotation

import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum

/**
 * 审计日志注解
 *
 * 标注在需要记录审计日志的方法上，自动记录操作日志
 *
 * 使用示例：
 * ```kotlin
 * @Audited(
 *     type = AuditTypeEnum.DATA,
 *     action = AuditActionEnum.CREATE,
 *     module = "用户管理",
 *     description = "创建用户"
 * )
 * fun createUser(request: CreateUserRequest): User { ... }
 * ```
 *
 * @author UIAM Team
 */
@Target(AnnotationTarget.FUNCTION)
@Retention(AnnotationRetention.RUNTIME)
@MustBeDocumented
annotation class Audited(
    /**
     * 审计类型
     */
    val type: AuditTypeEnum = AuditTypeEnum.DATA,

    /**
     * 操作类型
     */
    val action: AuditActionEnum = AuditActionEnum.READ,

    /**
     * 操作模块
     */
    val module: String = "",

    /**
     * 操作描述（支持 SpEL 表达式）
     * 例如："创建用户 #{#request.username}"
     */
    val description: String = "",

    /**
     * 目标对象类型
     */
    val targetType: String = "",

    /**
     * 目标对象 ID 的 SpEL 表达式
     * 例如："#result.id" 或 "#request.id"
     */
    val targetId: String = "",

    /**
     * 目标对象名称的 SpEL 表达式
     */
    val targetName: String = "",

    /**
     * 风险等级
     */
    val riskLevel: RiskLevelEnum = RiskLevelEnum.LOW,

    /**
     * 是否记录请求参数
     */
    val recordParams: Boolean = true,

    /**
     * 是否记录请求体
     */
    val recordBody: Boolean = false,

    /**
     * 是否记录响应
     */
    val recordResponse: Boolean = false,

    /**
     * 是否记录变更前数据
     */
    val recordBefore: Boolean = false,

    /**
     * 是否记录变更后数据
     */
    val recordAfter: Boolean = false,

    /**
     * 需要脱敏的字段名列表
     */
    val sensitiveFields: Array<String> = ["password", "secret", "token", "credential"]
)
