package net.uiam.agent.domain.enums

/**
 * 数字员工自主度分级（ADR-1）
 *
 * 决定数字员工在运行期的自主执行边界与风控自动降级目标：
 * - [L0_READONLY]：只读建议，禁止任何写/变更动作；
 * - [L1_SUPERVISED]：受监督执行，写操作须人工审批（默认起始等级）；
 * - [L2_BOUNDED]：限额内自主执行；
 * - [L3_AUTONOMOUS]：高信任完全自主协同。
 */
enum class AgentAutonomyLevel(val code: String, val rank: Int) {
    L0_READONLY("L0_READONLY", 0),
    L1_SUPERVISED("L1_SUPERVISED", 1),
    L2_BOUNDED("L2_BOUNDED", 2),
    L3_AUTONOMOUS("L3_AUTONOMOUS", 3);

    fun isReadOnlyOnly(): Boolean = this == L0_READONLY

    companion object {
        val DEFAULT = L1_SUPERVISED

        fun fromCodeOrNull(raw: String?): AgentAutonomyLevel? {
            if (raw.isNullOrBlank()) return null
            val normalized = raw.trim().uppercase()
            return entries.firstOrNull { it.code == normalized }
        }

        fun normalizeOrDefault(raw: String?): AgentAutonomyLevel =
            fromCodeOrNull(raw) ?: DEFAULT
    }
}
