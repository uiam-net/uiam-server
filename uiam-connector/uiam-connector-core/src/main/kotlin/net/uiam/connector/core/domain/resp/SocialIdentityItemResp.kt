package net.uiam.connector.core.domain.resp

/**
 * 社交身份列表项响应 DTO。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
data class SocialIdentityItemResp(
    /** 连接器类型（github/google/wechat…） */
    val connectorType: String?,
    /** 提供方侧用户标识 */
    val providerUserId: String?,
    /** 昵称 */
    val nickname: String? = null,
    /** 头像 URL */
    val avatar: String? = null,
    /** 绑定时间（ISO-8601） */
    val createdAt: String? = null
)
