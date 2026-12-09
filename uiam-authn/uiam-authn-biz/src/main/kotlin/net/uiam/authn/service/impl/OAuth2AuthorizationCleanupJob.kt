package net.uiam.authn.service.impl

import org.jooq.DSLContext
import org.jooq.impl.DSL.nvl
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.db.tables.AuthnOauth2Authorizations
import java.time.LocalDateTime

/**
 * 过期授权记录清理任务（integration-scenarios 005/085）
 *
 * `authn_oauth2_authorizations` 此前无任何清理：高频 refresh 轮换下每账号持续
 * 产生新记录，JDBC 存储模式无限增长（_FACTS §7）。
 *
 * 清理口径：记录的全部令牌（授权码/access/id_token/refresh/user_code/device_code）
 * 的 `*_expires_at` 均早于"当前时间 - 保留窗口"才删——即整条授权确已过期满
 * [RETENTION_DAYS] 天（保留窗口供审计/introspection 溯源）。NULL 过期时间
 * （该类型令牌不存在）视为 1970-01-01，不阻止删除。
 *
 * 可移植性：条件全部用 `COALESCE(col, epoch) < :cutoff` 比较——jOOQ `nvl` 按
 * 方言渲染（MySQL ifnull / PG coalesce），无任何方言专属语法；分批删除用
 * `id IN (SELECT id ... LIMIT :batch)`（MySQL 8 与 PG 均支持），避免单事务巨删。
 *
 * @author UIAM Team
 */
@Service
open class OAuth2AuthorizationCleanupJob(
    private val dsl: DSLContext
) {

    private val logger = LoggerFactory.getLogger(OAuth2AuthorizationCleanupJob::class.java)

    companion object {
        /** 过期后保留天数（审计/溯源窗口） */
        private const val RETENTION_DAYS = 7L

        /** 单批删除上限（事务体积有界） */
        private const val BATCH_LIMIT = 1000

        private val EPOCH: LocalDateTime = LocalDateTime.of(1970, 1, 1, 0, 0)
    }

    /** 每日 03:40 执行（避开 02:00 密钥轮换与 02:00 外部成员过期任务的既有窗口）；
     *  定时入口已迁任务中心（oauth2AuthorizationCleanupJobHandler，cron 归 job_definitions 正本） */
    open fun purgeExpiredAuthorizations() {
        val purged = purge(LocalDateTime.now())
        if (purged > 0) {
            logger.info("Purged {} fully-expired oauth2 authorization records (retention={}d)", purged, RETENTION_DAYS)
        }
    }

    /**
     * 删除全部令牌均已过期满保留窗口的授权记录。
     *
     * @param now 当前时间（可注入便于测试）
     * @return 本批删除条数（0 或 [BATCH_LIMIT]，剩余次日/下轮继续）
     */
    open fun purge(now: LocalDateTime): Int {
        val t = AuthnOauth2Authorizations.AUTHN_OAUTH2_AUTHORIZATIONS
        val cutoff = now.minusDays(RETENTION_DAYS)

        // 全部令牌类型都早于 cutoff（NULL 视为 epoch，不阻止删除）
        val allExpired = nvl(t.AUTHORIZATION_CODE_EXPIRES_AT, EPOCH).lt(cutoff)
            .and(nvl(t.ACCESS_TOKEN_EXPIRES_AT, EPOCH).lt(cutoff))
            .and(nvl(t.OIDC_ID_TOKEN_EXPIRES_AT, EPOCH).lt(cutoff))
            .and(nvl(t.REFRESH_TOKEN_EXPIRES_AT, EPOCH).lt(cutoff))
            .and(nvl(t.USER_CODE_EXPIRES_AT, EPOCH).lt(cutoff))
            .and(nvl(t.DEVICE_CODE_EXPIRES_AT, EPOCH).lt(cutoff))

        return dsl.delete(t)
            .where(t.ID.`in`(dsl.select(t.ID).from(t).where(allExpired).limit(BATCH_LIMIT)))
            .execute()
    }
}
