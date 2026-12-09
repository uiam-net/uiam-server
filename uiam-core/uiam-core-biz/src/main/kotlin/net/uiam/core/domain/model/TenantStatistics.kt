package net.uiam.core.domain.model

/**
 * 租户统计信息
 *
 * 提供租户的统计数据：
 * - 总数统计
 * - 状态分布
 * - 过期预警
 * - 标签分布
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
data class TenantStatistics(
    /**
     * 总租户数（未删除）
     */
    val total: Long,

    /**
     * 活跃租户数
     */
    val active: Long,

    /**
     * 暂停租户数
     */
    val suspended: Long,

    /**
     * 过期租户数
     */
    val expired: Long,

    /**
     * 30天内即将过期的租户数
     */
    val expiringIn30Days: Long,

    /**
     * 状态分布（状态名 -> 租户数）
     */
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
     * 获取最常用的标签（前5名）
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
            |  过期: $expired (${String.format("%.2f", getExpiredRate())}%)
            |  30天内过期: $expiringIn30Days
            |  状态分布: ${statusDistribution.size} 个不同状态
        """.trimMargin()
    }
}
