package net.uiam.core.exception

import net.uiam.core.domain.enums.ErrorCodeEnum

/**
 * 租户不匹配异常（P0 多租户中心化过滤方案 S4）。
 *
 * 由 [net.uiam.authn.filter.SpaceContextFilter] 在以下情况抛出：
 * - 请求声明的 tenant（`X-Tenant-Id` header）与 JWT `tenant_id` claim 不一致
 * - 请求声明的 space（`X-Space-Id` header）解析出的 tenant 与 JWT tenant 不一致
 *
 * 这是防止"用租户 A 的 token 访问租户 B 的数据"的核心防御——之前 header
 * 直接覆盖 JWT，是 AGENTS.md 硬规则下的安全漏洞。
 *
 * 被 [net.uiam.server.config.GlobalExceptionHandler] 捕获并序列化为 403 响应。
 *
 * @param jwtTenantId JWT 中的 tenant ID（可信源）
 * @param declaredTenantId 请求声明的 tenant ID（不可信）
 * @author UIAM Team
 * @since 1.0.0
 */
class TenantMismatchException(
    val jwtTenantId: Any?,
    val declaredTenantId: Any?
) : UiamException(
    ErrorCodeEnum.TENANT_MISMATCH,
    "Tenant mismatch: JWT tenant=$jwtTenantId, request tenant=$declaredTenantId"
)
