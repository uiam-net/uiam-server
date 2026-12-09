package net.uiam.authn.domain.entity

import java.time.LocalDateTime

/**
 * Token 交换审计日志实体
 *
 * 用于记录 RFC 8693 Token Exchange 操作的审计日志
 *
 * @author UIAM Team
 */
data class TokenExchangeLogEntity(
    var id: Long? = null,

    /** 对外 UUID */
    var uuid: String? = null,

    /** 租户 ID（0 = 系统哨兵值） */
    var tenantId: Long,

    /** 请求的客户端 ID */
    var clientId: String,

    /** 原始 Token ID（JWT jti） */
    var originalTokenId: String? = null,

    /** 原始 Token 的 subject */
    var originalSubject: String? = null,

    /** 原始 Token 的 actor（act claim） */
    var originalActor: String? = null,

    /** 交换后的 Token ID */
    var exchangedTokenId: String? = null,

    /** 交换后的 subject */
    var exchangedSubject: String? = null,

    /** 交换后的 actor */
    var exchangedActor: String? = null,

    /** 请求的 Token 类型 */
    var requestedTokenType: String? = null,

    /** 请求的 scope */
    var requestedScope: String? = null,

    /** 授予的 scope */
    var grantedScope: String? = null,

    /** 交换类型：impersonation, delegation */
    var exchangeType: String? = null,

    /** 请求 IP 地址 */
    var ipAddress: String? = null,

    /** 请求 User-Agent */
    var userAgent: String? = null,

    /** 状态：success, failed */
    var status: String,

    /** 错误码（如果失败） */
    var errorCode: String? = null,

    /** 错误描述 */
    var errorDescription: String? = null,

    /** 创建时间 */
    var createdAt: LocalDateTime = LocalDateTime.now()
)
