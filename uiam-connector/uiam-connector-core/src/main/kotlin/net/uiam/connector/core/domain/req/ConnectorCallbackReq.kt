package net.uiam.connector.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank

/**
 * OAuth 回调请求
 *
 * wire format 锁定（终审 F-1）：全局 `spring.jackson.property-naming-strategy=SNAKE_CASE`
 * 下 redirectUri 线上键本就是 redirect_uri，显式注解锁死现状（托管登录页 JS 按 snake 键
 * 发送），不改变任何线上键名；code/state 单词无歧义不注。
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
data class ConnectorCallbackReq(
    /** 授权码 */
    @field:NotBlank
    val code: String,

    /** 回调地址（需与授权时一致） */
    @field:NotBlank
    @field:JsonProperty("redirect_uri")
    val redirectUri: String,

    /** 状态参数（防 CSRF，必填） */
    @field:NotBlank
    val state: String,

    /**
     * 认证 flow 会话令牌（task-14，可选）。
     * 传入时：登录成功后把主因子证据回填进该 flow 会话（按策略补 MFA），
     * 响应 flow 字段挂 continuation；不传则现语义零变化。
     */
    @field:JsonProperty("flow_token")
    val flowToken: String? = null,
)
