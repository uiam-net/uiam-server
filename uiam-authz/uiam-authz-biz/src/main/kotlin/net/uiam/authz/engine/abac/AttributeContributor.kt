package net.uiam.authz.engine.abac

import net.uiam.authz.domain.model.AuthorizationRequest

/**
 * 属性贡献者 SPI（ABAC 属性来源扩展点）
 *
 * 每次判定按命名空间组装属性快照；Spring 收集全部实现 bean，
 * 由 [net.uiam.authz.engine.ModelRoutedPermissionChecker]（判定请求组装点）
 * 按命名空间合并进 [AuthorizationRequest]。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
interface AttributeContributor {

    /**
     * 属性命名空间（`subject` / `resource` / `env`）
     */
    fun namespace(): String

    /**
     * 贡献该命名空间的属性快照
     */
    fun contribute(request: AuthorizationRequest): Map<String, Any?>
}
