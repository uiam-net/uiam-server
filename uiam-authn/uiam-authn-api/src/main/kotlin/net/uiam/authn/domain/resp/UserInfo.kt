package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 用户信息响应
 *
 * wire format 锁定（终审 F-1，随 LoginResp）：全局 SNAKE_CASE 策略下多词字段线上键
 * 本就是 snake_case，显式注解锁死现状；单词字段不注。
 *
 * @author UIAM Team
 * @since 2025-02-07
 * @updated 2026-03-27 添加tenantName字段用于租户选择登录
 */
data class UserInfo(
    @JsonProperty("user_id")
    val userId: String,

    val username: String,

    val nickname: String?,

    val email: String?,

    val phone: String?,

    val avatar: String?,

    @JsonProperty("tenant_id")
    val tenantId: String?,     // 所属租户 ID

    @JsonProperty("tenant_code")
    val tenantCode: String?,   // 所属租户编码

    @JsonProperty("tenant_name")
    val tenantName: String?,   // 所属租户名称（新增：用于显示租户信息）

    @JsonProperty("space_id")
    val spaceId: String?       // 所属空间 ID
)
