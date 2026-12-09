package net.uiam.audit.service.impl

import tools.jackson.core.type.TypeReference
import tools.jackson.databind.json.JsonMapper

/**
 * 安全摘要结果解析（纯函数，security-digest P5）。
 *
 * 白名单语义：digest 必须为非空字符串；focus_items 仅保留非空字符串、去重、上限 5 条。
 * 结构非法抛 RuntimeException（调用方重试一次后放弃）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
object SecurityDigestParser {

    /** 关注项上限 */
    private const val MAX_FOCUS_ITEMS = 5

    data class DigestNarrative(
        val digest: String,
        val focusItems: List<String>
    )

    private val mapper = JsonMapper.builder().build()

    /**
     * @throws RuntimeException 输出结构非法
     */
    fun parse(raw: String): DigestNarrative {
        val root = readObject(stripCodeFence(raw))
        val digest = (root["digest"] as? String)?.trim().orEmpty()
        if (digest.isEmpty()) {
            throw RuntimeException("LLM 输出缺少非空 digest")
        }
        val focusItems = (root["focus_items"] as? List<*>).orEmpty()
            .filterIsInstance<String>()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .take(MAX_FOCUS_ITEMS)
        return DigestNarrative(digest = digest, focusItems = focusItems)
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
