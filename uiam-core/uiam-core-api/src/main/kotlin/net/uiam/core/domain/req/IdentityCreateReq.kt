package net.uiam.core.domain.req

import jakarta.validation.constraints.NotBlank

/**
 * 创建身份请求
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
data class IdentityCreateReq(
    @field:NotBlank(message = "姓名不能为空")
    val name: String,

    val displayName: String? = null,
    val primaryEmail: String? = null,
    val primaryPhone: String? = null,
    val avatarUrl: String? = null,
    val source: String? = "MANUAL",
    val externalId: String? = null
)
