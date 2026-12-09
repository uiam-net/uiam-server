package net.uiam.authz.domain.model

import net.uiam.authz.domain.enums.AuthzModelTypeEnum

/**
 * 授权模型 SPI（多模型权限系统的扩展点）
 *
 * 实现类注册为 Spring bean 后，由 `PolicyDecisionService` 按 space 绑定的模型
 * （`tenant_spaces.authz_model`）自动路由。新模型（如未来 ReBAC）只需：
 * 新实现 + `AuthzModelTypeEnum` 新值，判定入口零改动。
 *
 * 契约：
 * - [evaluate] 不允许抛业务异常；策略缺失/求值失败应表达为
   [AuthorizationDecision.DecisionValue.NOT_APPLICABLE] 或 DENY（fail-closed）；
 * - 实现自带缓存策略（经 Spring Cache），管理端写路径负责 evict。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
interface AuthorizationModel {

    /**
     * 模型类型标识（与 `AuthzModelTypeEnum` 对应，路由索引用）
     */
    fun type(): AuthzModelTypeEnum

    /**
     * 对单个授权请求做判定
     */
    fun evaluate(request: AuthorizationRequest): AuthorizationDecision
}
