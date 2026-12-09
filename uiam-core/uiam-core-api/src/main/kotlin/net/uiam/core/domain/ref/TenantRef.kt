package net.uiam.core.domain.ref

/**
 * 租户最小引用对象（uuid 化关联引用，Ref 通用形态）。
 *
 * 用于其他资源的 Resp 中需要携带租户引用的场景：字段用语义名（如 `tenant`），
 * 不再暴露雪花 `tenantId: Long`。
 *
 * @author UIAM Team
 * @since 2026-08-30
 */
data class TenantRef(
    val uuid: String,
    val code: String? = null,
    val name: String? = null,
)
