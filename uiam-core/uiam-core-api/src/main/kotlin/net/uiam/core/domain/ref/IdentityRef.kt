package net.uiam.core.domain.ref

/**
 * 身份（用户账号）最小引用对象（uuid 化关联引用，Ref 通用形态）。
 *
 * @author UIAM Team
 * @since 2026-08-30
 */
data class IdentityRef(
    val uuid: String,
    val username: String? = null,
)
