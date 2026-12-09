package net.uiam.agent.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * Agent 实例化响应
 *
 * [clientSecret] 为一次性明文（服务端只存 {bcrypt} 哈希，语义同
 * ApplicationSecretResp）：仅本次实例化响应返回，绝不落日志/审计/事件，
 * 此后不可再查。`clientId` 为 OAuth 外部自然键（client_id），不受
 * UUID-only 契约限制。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentInstantiateResp(
    /** Agent 登记行摘要（UUID-only 契约形态） */
    @field:JsonProperty("agent")
    val agent: AgentResp,

    /** OAuth client_id（M2M 应用外部自然键，"agent-" 前缀） */
    @field:JsonProperty("client_id")
    val clientId: String,

    /** 明文 client_secret——仅此一次返回，关闭响应后无法再查看 */
    @field:JsonProperty("client_secret")
    val clientSecret: String?
)
