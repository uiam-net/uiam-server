package net.uiam.authn.domain.resp

/**
 * TOTP MFA setup 响应
 *
 * 由 [net.uiam.authn.service.IMfaService.setupTotp] 返回。
 * 用户拿到响应后：
 * 1. 把 `secret` 或 `qrCodeUrl` 录入验证器 App（Google Authenticator / 1Password 等）
 * 2. 用 App 生成的 6 位 code 调 `activate` 端点，并回传 `credentialId`
 *
 * @property credentialId pending credential 的对外 uuid；激活时回传此值定位凭证
 * @property secret TOTP Base32 密钥（用户可手动录入）
 * @property qrCodeUrl otpauth:// URL，可生成二维码扫码录入
 * @property issuer TOTP 颁发者（显示在验证器 App 中）
 * @property account TOTP 账户名（显示在验证器 App 中）
 *
 * @author UIAM Team
 */
data class TotpSetupResp(
    val credentialId: String,
    val secret: String,
    val qrCodeUrl: String,
    val issuer: String,
    val account: String
)
