package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 空间统计信息响应
 *
 * 提供空间的统计数据：
 * - 总数统计
 * - 状态分布
 * - 类型分布
 * - 所有者分布
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
data class SpaceStatisticsResp(
    /**
     * 总空间数（未删除）
     */
    @field:JsonProperty("total")
    val total: Long,

    /**
     * 活跃空间数
     */
    @field:JsonProperty("active")
    val active: Long,

    /**
     * 暂停空间数
     */
    @field:JsonProperty("suspended")
    val suspended: Long,

    /**
     * 禁用空间数
     */
    @field:JsonProperty("disabled")
    val disabled: Long,

    /**
     * 类型分布（类型名 -> 空间数）
     */
    @field:JsonProperty("type_distribution")
    val typeDistribution: Map<String?, Long>,

    /**
     * 所有者分布（所有者ID -> 空间数）
     */
    @field:JsonProperty("owner_distribution")
    val ownerDistribution: Map<String?, Long>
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
     * 获取禁用率
     */
    fun getDisabledRate(): Double {
        return if (total > 0) {
            disabled.toDouble() / total.toDouble() * 100
        } else {
            0.0
        }
    }

    /**
     * 获取最常用的类型（按数量排序）
     */
    fun getTopTypes(limit: Int = 3): List<Map.Entry<String?, Long>> {
        return typeDistribution.entries
            .sortedByDescending { it.value }
            .take(limit)
    }

    /**
     * 获取拥有空间最多的所有者（Top 5）
     */
    fun getTopOwners(limit: Int = 5): List<Map.Entry<String?, Long>> {
        return ownerDistribution.entries
            .sortedByDescending { it.value }
            .take(limit)
    }

    /**
     * 生成统计摘要
     */
    fun toSummary(): String {
        return """
            |空间统计信息:
            |  总数: $total
            |  活跃: $active (${String.format("%.2f", getActiveRate())}%)
            |  暂停: $suspended (${String.format("%.2f", getSuspendedRate())}%)
            |  禁用: $disabled (${String.format("%.2f", getDisabledRate())}%)
            |  类型分布: ${typeDistribution.size} 个不同类型
            |  所有者分布: ${ownerDistribution.size} 个所有者
        """.trimMargin()
    }
}
