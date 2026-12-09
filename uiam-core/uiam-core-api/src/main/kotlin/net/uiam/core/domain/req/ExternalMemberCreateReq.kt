package net.uiam.core.domain.req

import jakarta.validation.constraints.NotBlank
import java.time.OffsetDateTime

/**
 * 创建外包人员请求
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
data class ExternalMemberCreateReq(
    @field:NotBlank(message = "用户名不能为空")
    val username: String,

    val displayName: String? = null,
    val email: String? = null,
    val phone: String? = null,

    val contractStart: OffsetDateTime? = null,
    val contractEnd: OffsetDateTime? = null,

    val password: String? = null
)
