package net.uiam.audit.service.impl

import net.uiam.audit.domain.enums.IdentityQueryIntentEnum
import net.uiam.audit.domain.enums.MemberRiskLabelEnum
import tools.jackson.core.type.TypeReference
import tools.jackson.databind.json.JsonMapper

/**
 * 身份域自然语言查询参数解析（纯函数，identity-nl-query P17）。
 *
 * 安全边界：LLM 输出不可信。intent/label_code 不在合法集合 → 置 null；
 * keyword 截断到上限并剔除 LIKE 通配符与转义符（%/_/\，自然语言关键词里
 * 是噪声，从源头消除注入面）；days/limit 数值钳制；未知键一律忽略——
 * LLM 无法注入排序、租户、字段投影。结构非法抛 RuntimeException
 * （调用方重试一次后放弃）。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
object IdentityNaturalQueryParser {

    /** 休眠天数下限 */
    const val MIN_DAYS = 1

    /** 休眠天数上限（一年） */
    const val MAX_DAYS = 365

    /** 默认休眠天数 */
    const val DEFAULT_DAYS = 30

    /** 返回条数下限 */
    const val MIN_LIMIT = 1

    /** 返回条数上限 */
    const val MAX_LIMIT = 50

    /** 默认返回条数 */
    const val DEFAULT_LIMIT = 20

    /** 关键词长度上限 */
    const val MAX_KEYWORD_LENGTH = 64

    data class QuerySpec(
        val intent: IdentityQueryIntentEnum?,
        val keyword: String?,
        val days: Int,
        val labelCode: MemberRiskLabelEnum?,
        val limit: Int
    )

    private val mapper = JsonMapper.builder().build()

    /**
     * @throws RuntimeException 输出结构非法
     */
    fun parse(raw: String): QuerySpec {
        val root = readObject(stripCodeFence(raw))
        return QuerySpec(
            intent = IdentityQueryIntentEnum.fromCode(parseString(root["intent"])),
            keyword = sanitizeKeyword(parseString(root["keyword"])),
            days = parseIntOrNull(root["days"])?.coerceIn(MIN_DAYS, MAX_DAYS) ?: DEFAULT_DAYS,
            labelCode = MemberRiskLabelEnum.fromCode(parseString(root["label_code"])),
            limit = parseIntOrNull(root["limit"])?.coerceIn(MIN_LIMIT, MAX_LIMIT) ?: DEFAULT_LIMIT
        )
    }

    private fun sanitizeKeyword(value: String?): String? =
        value?.replace("\\", "")
            ?.replace("%", "")
            ?.replace("_", "")
            ?.take(MAX_KEYWORD_LENGTH)
            ?.takeIf { it.isNotEmpty() }

    private fun parseString(value: Any?): String? = (value as? String)?.trim()?.takeIf { it.isNotEmpty() }

    private fun parseIntOrNull(value: Any?): Int? = when (value) {
        is Number -> value.toInt()
        is String -> value.toIntOrNull()
        else -> null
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
