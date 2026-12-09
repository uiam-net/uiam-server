package net.uiam.core.domain.ref

/**
 * 空间最小引用对象（uuid 化关联引用，Ref 通用形态）。
 *
 * @author UIAM Team
 * @since 2026-08-30
 */
data class SpaceRef(
    val uuid: String,
    val code: String? = null,
    val name: String? = null,
)
