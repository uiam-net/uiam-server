package net.uiam.audit.service.impl

import tools.jackson.core.type.TypeReference
import tools.jackson.databind.json.JsonMapper

/**
 * 用户行为基线解读结果解析（纯函数，activity-digest P14）。
 *
 * 白名单语义：findings 必须非空；risk_items 仅保留非空字符串、去重、上限 5 条。
 * 结构非法抛 RuntimeException（调用方重试一次后放弃）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
object UserActivityDigestParser {

    /** 风险项上限 */
    private const val MAX_RISK_ITEMS = 5

    data class DigestNarrative(
        val findings: String,
        val riskItems: List<String>
    )

    private val mapper = JsonMapper.builder().build()

    /**
     * @throws RuntimeException 输出结构非法
     */
    fun parse(raw: String): DigestNarrative {
        val root = readObject(stripCodeFence(raw))
        val findings = (root["findings"] as? String)?.trim().orEmpty()
        if (findings.isEmpty()) {
            throw RuntimeException("LLM 输出缺少非空 findings")
        }
        val riskItems = (root["risk_items"] as? List<*>).orEmpty()
            .filterIsInstance<String>()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .take(MAX_RISK_ITEMS)
        return DigestNarrative(findings = findings, riskItems = riskItems)
    }

    private fun readObject(json: String): Map<String, Any?> = try {
        mapper.readValue(json, object : TypeReference<Map<String, Any?>>() {})
    } catch (e: Exception) {
        throw RuntimeException("LLM 输出不是合法 JSON 对象: ${e.message}", e)
    }

    /** 容忍 markdown 代码围栏（```json ... ```） */
    private fun stripCodeFence(raw: String): String {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("```")) return trimmed
        val withoutOpenFence = trimmed.removePrefix("```").removePrefix("json").removePrefix("JSON")
        val end = withoutOpenFence.lastIndexOf("```")
        val body = if (end >= 0) withoutOpenFence.take(end) else withoutOpenFence
        return body.trim()
    }
}
