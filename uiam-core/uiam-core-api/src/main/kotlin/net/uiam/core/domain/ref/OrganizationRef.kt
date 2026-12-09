package net.uiam.core.domain.ref

/**
 * 组织最小引用对象（uuid 化关联引用，Ref 通用形态）。
 *
 * 用于其他资源的 Resp 中需要携带组织引用的场景：字段用语义名（如 `team`），
 * 不再暴露雪花 `organizationId: Long`。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class OrganizationRef(
    val uuid: String,
    val name: String? = null,
)
