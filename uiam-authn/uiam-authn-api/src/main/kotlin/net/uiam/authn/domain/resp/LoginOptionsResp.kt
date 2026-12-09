package net.uiam.authn.domain.resp

/**
 * 第一方门户登录方式协商 Resp（`GET /v1/auth/login-options`，U1 user-app completion）
 *
 * 解析链：client_id → 应用 → 租户 → default_space_code 对应空间 → 连接器/passkey 开关；
 * 并提供门户渲染注册入口所需的 `self_signup_enabled`（sys_config `login.allow_self_signup`）。
 *
 * 降级：client_id 缺失 / 未知 → 连接器与 passkey 按关渲染（账密登录永远可用），
 * 自注册开关仍读系统级配置——绝不让门户登录页打不开。
 *
 * wire：全局 SNAKE_CASE 策略下键为 app_name / space_id / connectors / passkey_enabled /
 * qr_enabled / self_signup_enabled（嵌套 ConnectorOption 键 type / mode），
 * 单词无歧义字段不注 @JsonProperty（TotpSetupResp 同法）。
 *
 * uuid-only：Resp 全部为 uuid/自然键/布尔，无任何雪花 Long id。
 *
 * @property appName 展示用应用名（系统 branding.app_name 配置 → 应用 name → clientId → "uiam" 兜底）
 * @property spaceId 解析出的默认空间 uuid（client_id 缺失/未知或空间解析失败时为 null；
 *   门户登录页凭它调 connectors 端点的 space_id 参数 —— 登录前无上下文，空间必须由服务端下发）
 * @property connectors 该空间已启用的社交连接器（type + 登录模式 embedded/redirect）
 * @property passkeyEnabled 空间 passkey_enabled（client 未解析时为 false）
 * @property qrEnabled 扫码确认登录开关（恒 true，与托管页同口径）
 * @property selfSignupEnabled sys_config `login.allow_self_signup`（门户据此渲染注册入口）
 *
 * @author UIAM Team
 */
data class LoginOptionsResp(
    val appName: String = "uiam",
    val spaceId: String? = null,
    val connectors: List<ConnectorOption> = emptyList(),
    val passkeyEnabled: Boolean = false,
    val qrEnabled: Boolean = true,
    val selfSignupEnabled: Boolean = false,
) {
    /** 社交连接器入口项（mode 序列化口径与 auth-url 端点一致：小写枚举名） */
    data class ConnectorOption(
        val type: String,
        val mode: String,
    )
}
