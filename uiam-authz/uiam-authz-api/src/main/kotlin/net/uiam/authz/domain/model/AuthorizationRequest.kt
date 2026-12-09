package net.uiam.authz.domain.model

/**
 * 授权判定请求（进程内 SPI 契约，非 wire DTO）
 *
 * 一行式判定输入：谁（subject）在什么环境（environment）下对什么资源（resource）
 * 做什么动作（action）。spaceId 决定路由到哪个绑定模型（`tenant_spaces.authz_model`）。
 *
 * @param tenantId 租户 id（策略/条目的租户隔离面）
 * @param spaceId 空间 id；null 表示无空间上下文（回落 RBAC 判定）
 * @param subject 主体描述
 * @param action 动作/权限码（如 `doc:read`、`space:update`）
 * @param resource 资源描述
 * @param environment 环境属性（`now`、`ip` 等），ABAC 条件经 `env.xxx` 访问
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class AuthorizationRequest(
    val tenantId: Long?,
    val spaceId: Long?,
    val subject: SubjectDescriptor,
    val action: String,
    val resource: ResourceDescriptor,
    val environment: Map<String, Any?> = emptyMap(),
    /** Agent 上下文（agent_id / aic / autonomy_level / boundary 等），ABAC 经 agent.xxx 访问 */
    val agent: Map<String, Any?> = emptyMap(),
    /** 委托链上下文（mode / depth / actor_client_id / on_behalf_of），ABAC 经 delegation.xxx 访问 */
    val delegation: Map<String, Any?> = emptyMap(),
    /** 结构化动作/工具入参，ABAC 经 action.args.xxx 访问（审计仅落摘要） */
    val actionArgs: Map<String, Any?> = emptyMap(),
    /** 可选显式权限集（例如已按委托交集裁剪后的 JWT authorities；非 null 时 RBAC 基线优先校验此集合） */
    val explicitAuthorities: Collection<String>? = null,
)
