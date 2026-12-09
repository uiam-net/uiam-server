package net.uiam.authz.service.impl

import tools.jackson.core.type.TypeReference
import tools.jackson.databind.json.JsonMapper

/**
 * 权限集推荐结果解析（纯函数，perm-recommend P9）。
 *
 * 安全边界：LLM 输出不可信。code 不在目录白名单 → 丢弃；去重；
 * reason 空白 → 丢弃该项（证据要求）；上限 30；summary 必须非空。
 * 结构非法抛 RuntimeException（调用方重试一次后放弃）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
object PermissionRecommendationParser {

    /** 推荐项上限 */
    const val MAX_ITEMS = 30

    data class ParsedRecommendation(
        val summary: String,
        val recommendations: List<RecommendationPick>
    )

    data class RecommendationPick(
        val code: String,
        val reason: String
    )

    private val mapper = JsonMapper.builder().build()

    /**
     * @param validCodes 权限目录 code 白名单
     * @throws RuntimeException 输出结构非法
     */
    fun parse(raw: String, validCodes: Set<String>): ParsedRecommendation {
        val root = readObject(stripCodeFence(raw))
        val summary = (root["summary"] as? String)?.trim().orEmpty()
        if (summary.isEmpty()) {
            throw RuntimeException("LLM 输出缺少非空 summary")
        }
        val picks = (root["recommendations"] as? List<*>).orEmpty()
            .mapNotNull { item ->
                val code = ((item as? Map<*, *>)?.get("code") as? String)?.trim().orEmpty()
                val reason = ((item as? Map<*, *>)?.get("reason") as? String)?.trim().orEmpty()
                if (code.isEmpty() || reason.isEmpty()) {
                    null
                } else {
                    RecommendationPick(code = code, reason = reason)
                }
            }
            .filter { it.code in validCodes }
            .distinctBy { it.code }
            .take(MAX_ITEMS)
        return ParsedRecommendation(summary = summary, recommendations = picks)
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
