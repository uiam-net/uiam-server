package net.uiam.connector.core.domain.req

import jakarta.validation.constraints.NotBlank

/**
 * code2session 登录请求（小程序）
 *
 * @author UIAM Team
 * @since 2026-09-03
 */
data class ConnectorLoginReq(
    /** wx.login() 获得的 jsCode（一次性） */
    @field:NotBlank
    val jsCode: String,

    /** 目标空间 uuid（与 tenantCode 二选一，优先） */
    val spaceId: String? = null,

    /** 目标租户 code（如 crm-10001；spaceId 缺省时使用，落租户默认空间） */
    val tenantCode: String? = null,

    /** 小程序 scene 参数（可承载 tenantCode；优先级最低） */
    val scene: String? = null,
)
