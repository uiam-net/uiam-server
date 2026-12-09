package net.uiam.connector.core.domain.entity

import java.time.OffsetDateTime

/**
 * 社交身份实体
 *
 * 存储用户与第三方社交账号的绑定关系。
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
data class SocialIdentityEntity(

    var id: Long? = null,

    var uuid: String? = null,

    /** UIAM 用户 ID */
    var userId: Long? = null,

    /** Connector 类型 */
    var connectorType: String? = null,

    /** 第三方用户 ID（openId） */
    var providerUserId: String? = null,

    /** 联合 ID（unionId） */
    var unionId: String? = null,

    /** 昵称 */
    var nickname: String? = null,

    /** 头像 URL */
    var avatar: String? = null,

    /** 原始用户信息 JSON */
    var rawUserInfo: String? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null,

    /** 更新时间 */
    var updatedAt: OffsetDateTime? = null,

)
