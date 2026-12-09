package net.uiam.core.service.attribute

import tools.jackson.core.type.TypeReference
import tools.jackson.databind.json.JsonMapper

/**
 * 员工标签建议结果解析（纯函数，member-tag-suggestions P3）。
 *
 * LLM 输出的是选项 label；本解析器按白名单把 label 映射回选项 uuid，
 * 未知字段、未知 label、非字符串元素一律丢弃，重复去重。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
object MemberTagSuggestionParser {

    private val mapper = JsonMapper.builder().build()

    /**
     * @param allowed fieldUuid → (选项 label → 选项 uuid) 白名单
     * @return fieldUuid → 选项 uuid 列表（仅保留有有效建议的字段，保序）
     * @throws RuntimeException 输出结构非法（调用方重试一次后放弃）
     */
    fun parse(raw: String, allowed: Map<String, Map<String, String>>): Map<String, List<String>> {
        val root = readObject(stripCodeFence(raw))
        val tags = root["tags"] as? List<*>
            ?: throw RuntimeException("LLM 输出缺少 tags 数组")

        val result = LinkedHashMap<String, List<String>>()
        for (tag in tags) {
            val entry = tag as? Map<*, *> ?: continue
            val fieldId = entry["field_id"] as? String ?: continue
            val whitelist = allowed[fieldId] ?: continue
            val optionUuids = (entry["values"] as? List<*>).orEmpty()
                .filterIsInstance<String>()
                .mapNotNull { whitelist[it.trim()] }
                .distinct()
            if (optionUuids.isNotEmpty()) {
                result[fieldId] = optionUuids
            }
        }
        return result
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
