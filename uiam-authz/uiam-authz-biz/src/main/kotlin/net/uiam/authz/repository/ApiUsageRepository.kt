package net.uiam.authz.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.dao.DuplicateKeyException
import org.springframework.stereotype.Repository
import net.uiam.db.tables.AuthzApiUsage
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.time.LocalDateTime

/**
 * API 使用记录 Repository（api-usage-tracking S2）。
 *
 * upsert 走 select-then-insert/update 惯例（同 RiskLabelRepository，不引入
 * 方言 upsert）；并发首插撞唯一键时回退 update。计数语义：use_count =
 * 采样命中计数（节流窗口内多次调用由服务层挡掉，只到 1 次）。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
@Repository
open class ApiUsageRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = AuthzApiUsage.AUTHZ_API_USAGE

    /**
     * 记录一次使用采样：命中 uk(tenant, member, method, path) 则 use_count+1
     * 并刷新 last_used_at，否则插入新行。[now] 显式传入（无默认值，避免
     * Kotlin 默认参数桥方法干扰 Mock 验证）。
     */
    open fun recordUsage(
        tenantId: Long,
        membershipId: Long,
        method: String,
        path: String,
        now: LocalDateTime
    ): Boolean {
        val existingId = dsl.select(t.ID)
            .from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.MEMBERSHIP_ID.eq(membershipId))
            .and(t.METHOD.eq(method))
            .and(t.PATH.eq(path))
            .limit(1)
            .fetchOne(t.ID)
        if (existingId != null) {
            dsl.update(t)
                .set(t.USE_COUNT, t.USE_COUNT.add(1))
                .set(t.LAST_USED_AT, now)
                .set(t.UPDATED_AT, now)
                .where(t.ID.eq(existingId))
                .execute()
            return true
        }
        return try {
            dsl.insertInto(t)
                .set(t.ID, snowflakeIdGenerator.nextId())
                .set(t.UUID, UuidUtils.generateV7())
                .set(t.TENANT_ID, tenantId)
                .set(t.MEMBERSHIP_ID, membershipId)
                .set(t.METHOD, method)
                .set(t.PATH, path)
                .set(t.USE_COUNT, 1L)
                .set(t.FIRST_USED_AT, now)
                .set(t.LAST_USED_AT, now)
                .set(t.CREATED_AT, now)
                .set(t.UPDATED_AT, now)
                .execute() > 0
        } catch (e: DuplicateKeyException) {
            // 并发首插撞 uk：回退 update（丢了这一次计数采样，可接受）
            dsl.update(t)
                .set(t.USE_COUNT, t.USE_COUNT.add(1))
                .set(t.LAST_USED_AT, now)
                .set(t.UPDATED_AT, now)
                .where(t.TENANT_ID.eq(tenantId))
                .and(t.MEMBERSHIP_ID.eq(membershipId))
                .and(t.METHOD.eq(method))
                .and(t.PATH.eq(path))
                .execute() > 0
        }
    }
}
