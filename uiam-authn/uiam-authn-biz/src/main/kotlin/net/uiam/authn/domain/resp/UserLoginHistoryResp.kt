package net.uiam.authn.domain.resp

import java.time.OffsetDateTime

/**
 * 用户登录历史响应项。
 *
 * 对应 `security_login_attempts` 表中单条登录尝试记录，供前端安全 Tab 渲染。
 * 仅暴露安全审计所需的字段，不泄露内部 id / uuid / 设备指纹。
 *
 * @param attemptTime 尝试时间
 * @param ipAddress 登录 IP 地址
 * @param userAgent 用户代理（浏览器信息）
 * @param success 是否登录成功
 * @param failureReason 失败原因（成功时为 null）
 * @param loginType 登录类型（PASSWORD / SOCIAL 等）
 */
data class UserLoginHistoryResp(
    val attemptTime: OffsetDateTime?,
    val ipAddress: String?,
    val userAgent: String?,
    val success: Boolean,
    val failureReason: String?,
    val loginType: String?,
)
