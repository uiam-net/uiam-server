package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 租户统计信息响应
 *
 * 提供租户的统计数据：
 * - 总数统计
 * - 状态分布
 * - 到期提醒
 *
 * @author UIAM Team
 * @since 2026-02-17
 */
data class TenantStatisticsResp(
    /**
     * 总租户数（未删除）
     */
    @field:JsonProperty("total")
    val total: Long,

    /**
     * 活跃租户数
     */
    @field:JsonProperty("active")
    val active: Long,

    /**
     * 暂停租户数
     */
    @field:JsonProperty("suspended")
    val suspended: Long,

    /**
     * 已过期租户数
     */
    @field:JsonProperty("expired")
    val expired: Long,

    /**
     * 30天内即将到期的租户数
     */
    @field:JsonProperty("expiring_in_30_days")
    val expiringIn30Days: Long,

    /**
     * 状态分布（状态名 -> 租户数）
     */
    @field:JsonProperty("status_distribution")
    val statusDistribution: Map<String, Long>
) {
    /**
     * 获取活跃率
     */
    fun getActiveRate(): Double {
        return if (total > 0) {
            active.toDouble() / total.toDouble() * 100
        } else {
            0.0
        }
    }

    /**
     * 获取暂停率
     */
    fun getSuspendedRate(): Double {
        return if (total > 0) {
            suspended.toDouble() / total.toDouble() * 100
        } else {
            0.0
        }
    }

    /**
     * 获取过期率
     */
    fun getExpiredRate(): Double {
        return if (total > 0) {
            expired.toDouble() / total.toDouble() * 100
        } else {
            0.0
        }
    }

    /**
     * 获取最常见的状态（按数量排序）
     */
    fun getTopStatuses(limit: Int = 5): List<Map.Entry<String, Long>> {
        return statusDistribution.entries
            .sortedByDescending { it.value }
            .take(limit)
    }

    /**
     * 生成统计摘要
     */
    fun toSummary(): String {
        return """
            |租户统计信息:
            |  总数: $total
            |  活跃: $active (${String.format("%.2f", getActiveRate())}%)
            |  暂停: $suspended (${String.format("%.2f", getSuspendedRate())}%)
            |  已过期: $expired (${String.format("%.2f", getExpiredRate())}%)
            |  30天内到期: $expiringIn30Days
            |  状态分布: ${statusDistribution.size} 个不同状态
        """.trimMargin()
    }
}
