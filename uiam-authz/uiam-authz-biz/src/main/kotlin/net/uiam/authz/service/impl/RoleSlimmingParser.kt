package net.uiam.authz.service.impl

import tools.jackson.databind.json.JsonMapper
import tools.jackson.core.type.TypeReference

/**
 * 角色瘦身顾问 LLM 输出解析（role-mining S6）。
 *
 * P9/P12 同款钳制：剥代码围栏 → summary 非空强制 → 逐项结构校验 →
 * 角色白名单（role_code 必须在矩阵内）→ 权限引用白名单（必须在对应角色的矩阵行内）
 * → verdict 枚举（非法回退 KEEP）→ 去重 + 截断。结构非法抛 RuntimeException 交由
 * 重试层；引用越界静默丢弃。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
object RoleSlimmingParser {

    const val MAX_RECOMMENDATIONS = 30

    private val mapper = JsonMapper.builder().build()

    data class ParsedRecommendation(
        val roleCode: String,
        val verdict: String,
        val unusedCodes: List<String>,
        val borderlineCodes: List<String>,
        val rationale: String,
    )

    data class ParsedAnalysis(
        val summary: String,
        val recommendations: List<ParsedRecommendation>,
    )

    /**
     * @param validRoleCodes 矩阵内角色码
     * @param rolePermissionCodes role_code → 该角色矩阵行内的权限码集合
     */
    fun parse(
        raw: String,
        validRoleCodes: Set<String>,
        rolePermissionCodes: Map<String, Set<String>>,
    ): ParsedAnalysis {
        val root = readObject(stripCodeFence(raw))
        val summary = (root["summary"] as? String)?.trim().orEmpty()
        if (summary.isEmpty()) {
            throw RuntimeException("LLM 输出缺少非空 summary")
        }
        val recommendations = (root["recommendations"] as? List<*>).orEmpty()
            .mapNotNull { item -> parseRecommendation(item, validRoleCodes, rolePermissionCodes) }
            .distinctBy { it.roleCode }
            .take(MAX_RECOMMENDATIONS)
        return ParsedAnalysis(summary = summary, recommendations = recommendations)
    }

    private fun parseRecommendation(
        item: Any?,
        validRoleCodes: Set<String>,
        rolePermissionCodes: Map<String, Set<String>>,
    ): ParsedRecommendation? {
        val map = item as? Map<*, *> ?: return null
        val roleCode = (map["role_code"] as? String)?.trim().orEmpty()
        val rationale = (map["rationale"] as? String)?.trim().orEmpty()
        if (roleCode.isEmpty() || rationale.isEmpty()) return null
        if (roleCode !in validRoleCodes) return null
        val validCodes = rolePermissionCodes[roleCode].orEmpty()

        val verdict = when ((map["verdict"] as? String)?.trim()?.uppercase()) {
            "TRIM" -> "TRIM"
            "KEEP" -> "KEEP"
            else -> "KEEP"
        }
        val unusedCodes = parseCodes(map["unused_codes"], validCodes)
        return ParsedRecommendation(
            roleCode = roleCode,
            // 白名单过滤后无任何未使用证据的 TRIM 回退 KEEP（LLM 的 TRIM 缺乏矩阵支撑时不可信）
            verdict = if (verdict == "TRIM" && unusedCodes.isEmpty()) "KEEP" else verdict,
            unusedCodes = unusedCodes,
            borderlineCodes = parseCodes(map["borderline_codes"], validCodes),
            rationale = rationale,
        )
    }

    /** 引用白名单外的 code 静默丢弃（LLM 编造不可信） */
    private fun parseCodes(raw: Any?, validCodes: Set<String>): List<String> =
        (raw as? List<*>).orEmpty()
            .mapNotNull { (it as? String)?.trim()?.takeIf(String::isNotEmpty) }
            .filter { it in validCodes }
            .distinct()

    private fun readObject(json: String): Map<String, Any?> =
        mapper.readValue(json, object : TypeReference<Map<String, Any?>>() {})

    private fun stripCodeFence(raw: String): String {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("```")) return trimmed
        val withoutOpenFence = trimmed.removePrefix("```").removePrefix("json").removePrefix("JSON")
        val end = withoutOpenFence.lastIndexOf("```")
        val body = if (end >= 0) withoutOpenFence.take(end) else withoutOpenFence
        return body.trim()
    }
}
