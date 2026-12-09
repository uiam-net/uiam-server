package net.uiam.server.config.tenant

import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.UiamException

/**
 * 租户过滤违规异常。
 *
 * 由 [TenantScopeVisitListener] 在 DETECT_THROW 模式下抛出，表示某个 jOOQ 查询
 * 在访问租户隔离表时未带 `tenant_id` 谓词，绕过了多租户隔离边界。
 *
 * 被 [net.uiam.server.config.GlobalExceptionHandler] 捕获并序列化为 403 响应。
 * 违规的表名列表保存在 [tables]，便于审计与诊断。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class TenantFilterViolationException(
    message: String,
    val tables: List<String>
) : UiamException(ErrorCodeEnum.TENANT_FILTER_VIOLATION, message)
