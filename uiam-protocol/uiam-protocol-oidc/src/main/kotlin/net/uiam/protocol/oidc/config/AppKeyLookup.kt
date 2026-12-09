package net.uiam.protocol.oidc.config

import org.jooq.DSLContext
import org.springframework.stereotype.Component
import net.uiam.core.service.security.SecretEncryptionService
import net.uiam.db.tables.AuthnAppKeys
import java.time.Instant
import java.time.ZoneOffset

/**
 * 应用签名密钥查询助手（jOOQ 实现）。
 *
 * 收口 JWT 签名/验签链路对 `authn_app_keys` 的查询。需要私钥用于签名，
 * 故不能复用 [net.uiam.authn.service.IApplicationKeyService.findActiveKey]
 * （其返回的 `ApplicationKeyResp` 不暴露私钥）。
 *
 * 080 加密落地后 `private_key_encrypted` 列存 AES-256-GCM 密文（`enc:v1:` 前缀），
 * 读取侧经 [SecretEncryptionService.decryptIfEncrypted] 还原——存量明文行原样返回，
 * 随轮换/重写自然收敛为密文。
 *
 * @author UIAM Team
 */
@Component
class AppKeyLookup(
    private val dsl: DSLContext,
    private val secretEncryptionService: SecretEncryptionService
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = AuthnAppKeys.AUTHN_APP_KEYS

    /**
     * 查询应用的当前激活签名密钥（含私钥）。
     *
     * 等价 SQL：`SELECT kid, public_key, algorithm, private_key_encrypted, created_at
     *  FROM authn_app_keys WHERE app_id = ? AND use_status = 'ACTIVE' AND deleted_at IS NULL LIMIT 1`
     *
     * @return 活跃密钥信息；无则 null。
     */
    fun findActiveKey(appId: Long): KeyInfo? {
        return dsl.select(t.KID, t.PUBLIC_KEY, t.ALGORITHM, t.PRIVATE_KEY_ENCRYPTED, t.CREATED_AT)
            .from(t)
            .where(t.APP_ID.eq(appId))
            .and(t.USE_STATUS.eq("ACTIVE"))
            .and(t.DELETED_AT.isNull)
            .orderBy(t.PRIORITY.desc())
            .limit(1)
            .fetchOne { r -> r.toKeyInfo() }
    }

    /**
     * 查询应用当前应发布的全部密钥（ACTIVE + PASSIVE，按优先级降序）。
     *
     * 088 轮换窗口：旧 key 转 PASSIVE 后保留 25h，期间 JWKS 需同时发布新旧 kid，
     * 存量 token 才能在宽限期内继续离线验签。FUTURE key 不发布（尚未生效）。
     */
    fun findVisibleKeys(appId: Long): List<KeyInfo> {
        return dsl.select(t.KID, t.PUBLIC_KEY, t.ALGORITHM, t.PRIVATE_KEY_ENCRYPTED, t.CREATED_AT)
            .from(t)
            .where(t.APP_ID.eq(appId))
            .and(t.USE_STATUS.`in`("ACTIVE", "PASSIVE"))
            .and(t.DELETED_AT.isNull)
            .orderBy(t.PRIORITY.desc())
            .fetch { r -> r.toKeyInfo() }
    }

    private fun org.jooq.Record.toKeyInfo(): KeyInfo = KeyInfo(
        kid = this[t.KID],
        publicKey = this[t.PUBLIC_KEY],
        privateKey = secretEncryptionService.decryptIfEncrypted(this[t.PRIVATE_KEY_ENCRYPTED]),
        algorithm = this[t.ALGORITHM],
        createdAt = this[t.CREATED_AT]?.let { it.toInstant(ZoneOffset.UTC) }
    )

    /**
     * 密钥信息（含私钥，仅供 JWT 签名内部使用）。
     */
    data class KeyInfo(
        val kid: String?,
        val publicKey: String?,
        val privateKey: String?,
        val algorithm: String?,
        val createdAt: Instant? = null
    )
}
