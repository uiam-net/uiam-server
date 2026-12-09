package net.uiam.agent.domain.model

import com.fasterxml.jackson.annotation.JsonProperty
import tech.zhenbei.unilibs.common.util.json.JacksonUtils

/**
 * Agent 行为边界（ADR-2：只严不宽实时天花板）
 *
 * 对应 `agent_templates.boundary` 与 `identity_agent_identities.boundary_override` JSON 结构：
 * - `denied_actions`：禁止的动作/工具/权限码（支持精确匹配或 `prefix:*` 通配）；
 * - `requires_approval_for`：触发动作级审批的动作/工具列表；
 * - `max_data_classification`：最高可访问数据密级（PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED，兼容 S1-S4）；
 * - `max_data_scope`：数据范围上限（`all` < `dept_and_sub` < `dept_only` < `self`，数值越大越严）；
 * - `allowed_org_uuids`：可访问组织 uuid 白名单（空集 = 不限制）。
 */
data class AgentBoundary(
    @field:JsonProperty("denied_actions")
    val deniedActions: Set<String> = emptySet(),

    @field:JsonProperty("requires_approval_for")
    val requiresApprovalFor: Set<String> = emptySet(),

    @field:JsonProperty("max_data_classification")
    val maxDataClassification: String? = null,

    @field:JsonProperty("budgets")
    val budgets: Map<String, Any?> = emptyMap(),

    @field:JsonProperty("require_dpop")
    val requireDpop: Boolean = false,

    @field:JsonProperty("max_data_scope")
    val maxDataScope: String? = null,

    @field:JsonProperty("allowed_org_uuids")
    val allowedOrgUuids: Set<String> = emptySet()
) {

    fun isActionDenied(action: String?): Boolean {
        if (action.isNullOrBlank()) return false
        return matchesAnyPattern(action.trim(), deniedActions)
    }

    fun requiresApproval(action: String?): Boolean {
        if (action.isNullOrBlank()) return false
        return matchesAnyPattern(action.trim(), requiresApprovalFor)
    }

    fun toMap(): Map<String, Any> = buildMap {
        if (deniedActions.isNotEmpty()) put("denied_actions", deniedActions.sorted())
        if (requiresApprovalFor.isNotEmpty()) put("requires_approval_for", requiresApprovalFor.sorted())
        if (!maxDataClassification.isNullOrBlank()) put("max_data_classification", maxDataClassification)
        if (budgets.isNotEmpty()) put("budgets", budgets)
        if (requireDpop) put("require_dpop", true)
        if (!maxDataScope.isNullOrBlank()) put("max_data_scope", maxDataScope)
        if (allowedOrgUuids.isNotEmpty()) put("allowed_org_uuids", allowedOrgUuids.sorted())
    }

    companion object {
        private val CLASSIFICATION_RANK = mapOf(
            "PUBLIC" to 0, "S1" to 0,
            "INTERNAL" to 1, "S2" to 1,
            "CONFIDENTIAL" to 2, "S3" to 2,
            "RESTRICTED" to 3, "S4" to 3
        )

        /** 数据范围秩：数值越大越严（`all` 不限 → `self` 仅本人）。 */
        val DATA_SCOPE_RANK: Map<String, Int> = mapOf(
            "all" to 0,
            "dept_and_sub" to 1,
            "dept_only" to 2,
            "self" to 3
        )

        /** 非空白但非法（不在 [DATA_SCOPE_RANK] 内，如拼写错误）时的 fail-closed 兜底。 */
        const val DATA_SCOPE_FAIL_CLOSED = "self"

        /** 非空白但非法（不在 [CLASSIFICATION_RANK] 内，如拼写错误）的 cap 的 fail-closed 兜底：最严合法密级。 */
        const val CLASSIFICATION_FAIL_CLOSED = "PUBLIC"

        /**
         * 取两者中更严的数据范围上限（秩更高者），只严不宽：
         * - 双方均为 null/空白（未设置）→ null；
         * - 一方为 null/空白（未设置）→ 取另一侧（若另一侧为非法值则收紧到 [DATA_SCOPE_FAIL_CLOSED]）；
         * - 任一方非空白但非法（不在 [DATA_SCOPE_RANK] 内，大小写/空白不敏感查找）→ fail-closed 收紧到
         *   [DATA_SCOPE_FAIL_CLOSED]，杜绝损坏的模板 scope 静默放大为另一侧的范围。
         */
        fun tightenDataScope(a: String?, b: String?): String? {
            val cleanA = a?.trim()?.takeIf { it.isNotBlank() }
            val cleanB = b?.trim()?.takeIf { it.isNotBlank() }
            if (cleanA == null && cleanB == null) return null
            if (cleanA != null && dataScopeRank(cleanA) == null) return DATA_SCOPE_FAIL_CLOSED
            if (cleanB != null && dataScopeRank(cleanB) == null) return DATA_SCOPE_FAIL_CLOSED
            if (cleanA == null) return cleanB
            if (cleanB == null) return cleanA
            val rankA = dataScopeRank(cleanA) ?: 0
            val rankB = dataScopeRank(cleanB) ?: 0
            return if (rankA >= rankB) cleanA else cleanB
        }

        /**
         * 组织白名单交集（只严不宽）：
         * 双方非空取交集；一方空集（= 未限制）取另一方；双方均空 → 空集。
         */
        fun intersectOrgUuids(a: Set<String>, b: Set<String>): Set<String> = when {
            a.isEmpty() -> b
            b.isEmpty() -> a
            else -> a intersect b
        }

        /**
         * 只严不宽合并：
         * - denied_actions 与 requires_approval_for 取并集（实例只能追加限制）；
         * - max_data_classification 取两者中密级更低的上限；
         * - max_data_scope 取两者中范围更严的上限；
         * - allowed_org_uuids 取交集（空集语义 = 未限制）。
         */
        fun mergeTighter(template: AgentBoundary?, override: AgentBoundary?): AgentBoundary {
            if (template == null && override == null) return AgentBoundary()
            if (template == null) return override!!
            if (override == null) return template
            val tighterClass = pickTighterClassification(
                template.maxDataClassification,
                override.maxDataClassification
            )
            return AgentBoundary(
                deniedActions = template.deniedActions + override.deniedActions,
                requiresApprovalFor = template.requiresApprovalFor + override.requiresApprovalFor,
                maxDataClassification = tighterClass,
                budgets = template.budgets + override.budgets,
                requireDpop = template.requireDpop || override.requireDpop,
                maxDataScope = tightenDataScope(template.maxDataScope, override.maxDataScope),
                allowedOrgUuids = intersectOrgUuids(template.allowedOrgUuids, override.allowedOrgUuids)
            )
        }

        fun fromJson(json: String?): AgentBoundary? {
            val text = json?.takeIf { it.isNotBlank() } ?: return null
            val raw = runCatching { JacksonUtils.parseMap(text) }.getOrNull() ?: return null
            return fromMap(raw)
        }

        fun fromMap(raw: Map<*, *>?): AgentBoundary? {
            if (raw == null || raw.isEmpty()) return null
            val denied = extractStringSet(raw["denied_actions"] ?: raw["deniedActions"])
            val approval = extractStringSet(raw["requires_approval_for"] ?: raw["requiresApprovalFor"])
            val maxClass = (raw["max_data_classification"] ?: raw["maxDataClassification"])
                ?.toString()?.trim()?.takeIf { it.isNotBlank() }
            @Suppress("UNCHECKED_CAST")
            val budgets = (raw["budgets"] as? Map<String, Any?>).orEmpty()
            val requireDpop = (raw["require_dpop"] ?: raw["requireDpop"])?.toString()?.toBooleanStrictOrNull() == true
            val maxScope = (raw["max_data_scope"] ?: raw["maxDataScope"])
                ?.toString()?.trim()?.takeIf { it.isNotBlank() }
            val orgUuids = extractStringSet(raw["allowed_org_uuids"] ?: raw["allowedOrgUuids"])
            if (denied.isEmpty() && approval.isEmpty() && maxClass == null && budgets.isEmpty() && !requireDpop &&
                maxScope == null && orgUuids.isEmpty()
            ) return null
            return AgentBoundary(
                deniedActions = denied,
                requiresApprovalFor = approval,
                maxDataClassification = maxClass,
                budgets = budgets,
                requireDpop = requireDpop,
                maxDataScope = maxScope,
                allowedOrgUuids = orgUuids
            )
        }

        fun classificationRank(raw: String?): Int? =
            raw?.trim()?.uppercase()?.let(CLASSIFICATION_RANK::get)

        fun dataScopeRank(raw: String?): Int? =
            raw?.trim()?.lowercase()?.let(DATA_SCOPE_RANK::get)

        /**
         * 取两者中更严的数据密级上限（秩更低者），只严不宽：
         * - 双方均为 null/空白（未设置）→ null；
         * - 一方为 null/空白（未设置）→ 取另一侧（若另一侧为非法值则收紧到 [CLASSIFICATION_FAIL_CLOSED]）；
         * - 任一方非空白但非法（不在 [CLASSIFICATION_RANK] 内，大小写/空白不敏感查找）→ fail-closed 收紧到
         *   [CLASSIFICATION_FAIL_CLOSED]，杜绝损坏的模板密级 cap 静默放大为另一侧的密级。
         */
        private fun pickTighterClassification(a: String?, b: String?): String? {
            val cleanA = a?.trim()?.takeIf { it.isNotBlank() }
            val cleanB = b?.trim()?.takeIf { it.isNotBlank() }
            if (cleanA == null && cleanB == null) return null
            if (cleanA != null && classificationRank(cleanA) == null) return CLASSIFICATION_FAIL_CLOSED
            if (cleanB != null && classificationRank(cleanB) == null) return CLASSIFICATION_FAIL_CLOSED
            if (cleanA == null) return cleanB
            if (cleanB == null) return cleanA
            val rankA = classificationRank(cleanA) ?: 0
            val rankB = classificationRank(cleanB) ?: 0
            return if (rankA <= rankB) cleanA else cleanB
        }

        private fun extractStringSet(value: Any?): Set<String> = when (value) {
            is Collection<*> -> value.mapNotNull { it?.toString()?.trim()?.takeIf { s -> s.isNotEmpty() } }.toSet()
            else -> emptySet()
        }

        private fun matchesAnyPattern(target: String, patterns: Set<String>): Boolean {
            if (patterns.isEmpty()) return false
            for (pattern in patterns) {
                if (pattern == "*") return true
                if (pattern.equals(target, ignoreCase = true)) return true
                if (pattern.endsWith("*")) {
                    val prefix = pattern.dropLast(1)
                    if (target.startsWith(prefix, ignoreCase = true)) return true
                }
            }
            return false
        }
    }
}
