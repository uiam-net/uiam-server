package net.uiam.protocol.oidc.repository

import org.jooq.DSLContext
import org.springframework.stereotype.Repository
import net.uiam.db.tables.AuthnApplicationSecrets
import net.uiam.db.tables.AuthnApplications
import java.time.LocalDateTime

/**
 * 应用 client_secret 多密钥读侧（integration-scenarios 023）。
 *
 * jOOQ 直查 `authn_application_secrets`（023 新表）：
 * - [findGraceSecretHashes]：按 clientId 取**未过期 GRACE** 密钥哈希集合，
 *   供 [UiamClientSecretAuthenticationProvider] 多候选匹配（旧 secret 宽限窗口内仍可认证）；
 * - [touchLastUsed]：GRACE 密钥认证成功时回写 last_used_at（区分新旧密钥实际使用）。
 *
 * 写侧（rotate/revoke）在 authn-biz 的 ApplicationSecretService；两处共享 jOOQ 生成表。
 *
 * @author UIAM Team
 */
@Repository
open class ApplicationSecretReader(
    private val dsl: DSLContext
) {

    private val s = AuthnApplicationSecrets.AUTHN_APPLICATION_SECRETS
    private val app = AuthnApplications.AUTHN_APPLICATIONS

    /**
     * 取应用的未过期 GRACE 密钥哈希集合（宽限窗口内的旧 secret 候选）。
     * 应用不存在或无 GRACE 行返回空集合。
     */
    open fun findGraceSecretHashes(clientId: String): List<String> {
        // 用整行 fetch + get(field)（jOOQ mock 场景下投影 fetch 取值不稳）
        val appId = dsl.selectFrom(app)
            .where(app.CLIENT_ID.eq(clientId))
            .and(app.DELETED_AT.isNull)
            .fetchOne()
            ?.get(app.ID) ?: return emptyList()

        return dsl.selectFrom(s)
            .where(s.APPLICATION_ID.eq(appId))
            .and(s.STATUS.eq("GRACE"))
            .and(s.EXPIRES_AT.greaterThan(LocalDateTime.now()))
            .fetch()
            .map { it.get(s.SECRET_HASH) }
    }

    /** GRACE 密钥认证成功：按哈希定位行回写 last_used_at（尽力而为，失败不阻断认证） */
    open fun touchLastUsed(secretHash: String) {
        runCatching {
            dsl.update(s)
                .set(s.LAST_USED_AT, LocalDateTime.now())
                .where(s.SECRET_HASH.eq(secretHash))
                .and(s.STATUS.eq("GRACE"))
                .execute()
        }
    }
}
