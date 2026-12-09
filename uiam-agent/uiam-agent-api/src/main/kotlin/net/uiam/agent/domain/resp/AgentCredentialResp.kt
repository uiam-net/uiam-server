package net.uiam.agent.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime

/**
 * Agent 凭据轮换响应
 *
 * [clientSecret] 为一次性明文（服务端只存 {bcrypt} 哈希，语义同
 * ApplicationSecretResp）：仅本次轮换响应返回，绝不落日志/审计/事件，
 * 此后不可再查。`clientId` 为 OAuth 外部自然键（client_id），不受
 * UUID-only 契约限制。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentCredentialResp(
    /** OAuth client_id（M2M 应用外部自然键，"agent-" 前缀） */
    @field:JsonProperty("client_id")
    val clientId: String?,

    /** 明文 client_secret——仅此一次返回，关闭响应后无法再查看 */
    @field:JsonProperty("client_secret")
    val clientSecret: String?,

    /** secret 暴露时间（一次性语义标记） */
    @field:JsonProperty("secret_exposed_at")
    val secretExposedAt: OffsetDateTime = OffsetDateTime.now(),

    /** 旧密钥宽限期（小时，双密钥重叠轮换） */
    @field:JsonProperty("grace_period_hours")
    val gracePeriodHours: Long? = null,

    /** 旧密钥过期时间 */
    @field:JsonProperty("previous_secret_expires_at")
    val previousSecretExpiresAt: OffsetDateTime? = null
)
