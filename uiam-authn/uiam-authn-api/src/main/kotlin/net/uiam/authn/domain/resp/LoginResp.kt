package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 登录响应
 *
 * wire format 锁定（终审 F-1）：全局 `spring.jackson.property-naming-strategy=SNAKE_CASE`
 * 下本类线上键本就是 snake_case；显式 @JsonProperty 仅为锁死既有 wire format
 * （托管登录页 JS 与资源方均按 snake 键读取），不改变任何线上键名。
 * 单词无歧义字段（user/username/code 等）按仓库惯例不注（QrLoginSessionResp 同法）。
 *
 * @author UIAM Team
 * @since 2025-02-07
 * @updated 2026-03-24 v3.0 架构升级：添加空间选择支持
 */
data class LoginResp(
    @JsonProperty("access_token")
    val accessToken: String = "",

    @JsonProperty("refresh_token")
    val refreshToken: String = "",

    @JsonProperty("token_type")
    val tokenType: String = "Bearer",

    @JsonProperty("expires_in")
    val expiresIn: Long = 0,

    val user: UserInfo? = null,  // Token 刷新时可能不返回用户信息

    @JsonProperty("requires_tenant_selection")
    val requiresTenantSelection: Boolean = false,  // 是否需要选择租户

    @JsonProperty("available_tenants")
    val availableTenants: List<TenantInfo>? = null,  // 可选租户列表

    @JsonProperty("selection_token")
    val selectionToken: String? = null,  // 租户选择临时凭证（密码验证通过后下发，免密 select 用，5min 一次性）

    @JsonProperty("requires_space_selection")
    val requiresSpaceSelection: Boolean = false,  // v3.0: 是否需要选择空间

    @JsonProperty("available_spaces")
    val availableSpaces: List<SpaceInfo>? = null,  // v3.0: 可选空间列表

    @JsonProperty("requires_mfa")
    val requiresMfa: Boolean = false,  // 是否需要 MFA 验证

    @JsonProperty("mfa_token")
    val mfaToken: String? = null,      // MFA 临时凭证（用于换取真实 token）
)

/**
 * 租户信息（用于登录时选择）
 *
 * 全字段单词无歧义（id/code/name/logo 两种策略同形），不注解。
 */
data class TenantInfo(
    val id: String,
    val code: String,
    val name: String,
    val logo: String? = null
)

/**
 * 空间信息（用于登录时选择）- v3.0 新增
 */
data class SpaceInfo(
    val id: String,
    val code: String,
    val name: String,
    @JsonProperty("tenant_id")
    val tenantId: String  // 所属租户 ID
)
