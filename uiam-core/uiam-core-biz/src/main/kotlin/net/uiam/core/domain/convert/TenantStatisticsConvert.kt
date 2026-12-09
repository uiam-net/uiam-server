package net.uiam.core.domain.convert

import net.uiam.core.domain.resp.TenantStatisticsResp

/**
 * 将 Map 转换为 TenantStatisticsResp
 *
 * @author UIAM Team
 * @since 2026-02-17
 */
fun Map<String, Any>.toTenantStatistics(): TenantStatisticsResp {
    return TenantStatisticsResp(
        total = (this["total"] as? Number)?.toLong() ?: 0L,
        active = (this["active"] as? Number)?.toLong() ?: 0L,
        suspended = (this["suspended"] as? Number)?.toLong() ?: 0L,
        expired = (this["expired"] as? Number)?.toLong() ?: 0L,
        expiringIn30Days = (this["expiringIn30Days"] as? Number)?.toLong() ?: 0L,
        statusDistribution = (this["statusDistribution"] as? Map<String, Number>)?.mapValues { it.value.toLong() }
            ?: emptyMap()
    )
}
