package net.uiam.authn.domain.resp

import java.time.OffsetDateTime

/**
 * 已启用 MFA factor 响应（用户自助因子清单）
 *
 * 由 [net.uiam.authn.service.IMfaService.listFactors] 返回，
 * 仅含已启用且已验证的凭证（待激活的 setup 行与临时验证码不在此列）。
 *
 * wire：全局 SNAKE_CASE 策略下键为 credential_id / type / created_at / last_used_at，
 * 单词无歧义字段不注 @JsonProperty（TotpSetupResp 同法）。
 *
 * @property credentialId 凭证对外 uuid（删除 factor 端点的路径参数回显）
 * @property type MFA 类型（TOTP / SMS / EMAIL）
 * @property createdAt 绑定时间（可空：存量行为空）
 * @property lastUsedAt 最近一次验证使用时间（可空：从未使用为空）
 *
 * @author UIAM Team
 */
data class MfaFactorResp(
    val credentialId: String,
    val type: String,
    val createdAt: OffsetDateTime? = null,
    val lastUsedAt: OffsetDateTime? = null
)
