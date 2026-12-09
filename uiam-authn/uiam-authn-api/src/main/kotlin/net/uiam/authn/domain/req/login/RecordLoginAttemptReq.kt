package net.uiam.authn.domain.req.login

import net.uiam.authn.domain.enums.LoginTypeEnum

/**
 * 记录登录尝试请求DTO
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class RecordLoginAttemptReq(
    /** 租户ID */
    val tenantId: Long? = null,

    /** 用户名 */
    val username: String,

    /** 登录类型 */
    val loginType: LoginTypeEnum = LoginTypeEnum.PASSWORD,

    /** 是否登录成功 */
    val success: Boolean,

    /** 失败原因（失败时必填） */
    val failureReason: String? = null,

    /** 登录IP地址 */
    val ipAddress: String? = null,

    /** 用户代理 */
    val userAgent: String? = null,

    /** 设备指纹 */
    val deviceFingerprint: String? = null
)
