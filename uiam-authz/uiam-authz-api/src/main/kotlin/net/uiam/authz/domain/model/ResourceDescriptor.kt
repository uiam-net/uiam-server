package net.uiam.authz.domain.model

/**
 * 授权资源描述（进程内 SPI 契约，非 wire DTO）
 *
 * PDP 不反查业务资源：资源属性由调用方在构造时传入快照。
 *
 * @param type 资源类型（如 `api`、`document`、`space`）
 * @param uuid 资源 uuid（动作级检查可为 null，ACL 模型对 null 直接 NOT_APPLICABLE）
 * @param attributes 资源属性快照，ABAC 条件经 `resource.xxx` 命名空间访问
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class ResourceDescriptor(
    val type: String,
    val uuid: String? = null,
    val attributes: Map<String, Any?> = emptyMap(),
)
