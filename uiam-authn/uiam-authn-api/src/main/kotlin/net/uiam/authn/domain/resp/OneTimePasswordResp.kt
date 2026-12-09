package net.uiam.authn.domain.resp

import java.time.OffsetDateTime

/**
 * 一次性密码签发响应（D2）。
 *
 * `POST /admv1/users/{uuid}/one-time-passwords` → 201；明文只在本响应出现一次，
 * 服务端只留 BCrypt hash 与 `secret_metadata` 上的有效期标记（D1）。
 * wire 键名随全局 SNAKE_CASE 策略：`password` / `expires_at`。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class OneTimePasswordResp(

    /** 一次性明文密码（仅本次响应可见；员工首次登录后必须改密） */
    val password: String,

    /** 一次性密码失效时间（24 小时，D4；过期后按普通凭据错误处理） */
    val expiresAt: OffsetDateTime,
)
