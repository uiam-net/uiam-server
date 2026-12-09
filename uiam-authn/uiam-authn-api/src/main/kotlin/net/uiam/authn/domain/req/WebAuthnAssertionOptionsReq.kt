package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * Passkey 认证选项请求
 *
 * wire format 锁定（终审 F-1）：全局 SNAKE_CASE 策略下 userIdentifier 线上键本就是
 * user_identifier，显式注解锁死现状（托管登录页 JS 按 snake 键发送），不改变任何
 * 线上键名——注意 assertion result（WebAuthnLoginReq）按 WebAuthn 惯例显式锁的是
 * camelCase（userIdentifier），两端点键名不同属既有事实，勿"顺手统一"。
 *
 * @author UIAM Team
 */
@Schema(description = "Passkey 认证选项请求")
data class WebAuthnAssertionOptionsReq(

    @field:Schema(description = "用户标识（用户名或邮箱）", example = "user@example.com", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("user_identifier")
    val userIdentifier: String? = null,

    @field:Schema(description = "空间 UUID（可选；无状态登录页显式指定）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("space_id")
    val spaceId: String? = null
)
