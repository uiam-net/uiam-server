package net.uiam.agent.security

import org.jooq.DSLContext
import org.springframework.stereotype.Component
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.db.tables.TenantTenants
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

/**
 * tenant_id（雪花 Long）→ tenant uuid 的解析器。
 *
 * UUID-only 契约：/v1/decisions 注入头用 uuid，雪花 id 不出服务端边界。
 * 查询带进程内 TTL 缓存（含失败结果），避免每请求一次 DB 往返；
 * TTL 窗口内的租户删除最迟 TTL 秒后可见。
 */
@Component
open class TenantRefResolver(
    private val dsl: DSLContext,
    private val props: DecisionProperties
) {

    /** tenantId → (uuid, cachedAt)；uuid 为 null 表示 TTL 内已确认的「租户不存在」。 */
    private val cache = ConcurrentHashMap<Long, Pair<String?, Instant>>()

    /** tenant_id → tenant uuid（UUID-only 契约：注入头用 uuid，不用雪花 Long）。 */
    open fun uuidOf(tenantId: Long): String? {
        val now = Instant.now()
        cache[tenantId]?.let { (uuid, at) ->
            if (at.plusSeconds(props.tenantCacheTtlSeconds).isAfter(now)) return uuid
        }
        val uuid = queryUuid(tenantId)
        cache[tenantId] = uuid to now
        return uuid
    }

    /**
     * 直查 tenant_tenants.UUID（仅 ID/UUID 两列，DELETED_AT 过滤软删行）。
     * 租户表是行源本身、不属于任何租户作用域，故显式 runWithoutTenantFilter 绕过租户过滤。
     */
    private fun queryUuid(tenantId: Long): String? = runWithoutTenantFilter {
        val t = TenantTenants.TENANT_TENANTS
        dsl.select(t.UUID)
            .from(t)
            .where(t.ID.eq(tenantId))
            .and(t.DELETED_AT.isNull)
            .fetchOne(t.UUID)
    }
}
