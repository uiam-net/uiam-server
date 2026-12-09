package net.uiam.audit.service.impl

import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditResultEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import tools.jackson.core.type.TypeReference
import tools.jackson.databind.json.JsonMapper

/**
 * 审计自然语言查询参数解析（纯函数，audit-nl-query P8）。
 *
 * 安全边界：LLM 输出不可信。枚举值不在合法集合 → 丢弃该过滤器（置 null）；
 * 字符串截断到上限；hours_back/limit 数值钳制；未知键一律忽略——
 * LLM 无法注入排序、租户、字段投影。结构非法抛 RuntimeException
 * （调用方重试一次后放弃）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
object AuditNaturalQueryParser {

    /** 时间窗下限（小时） */
    const val MIN_HOURS_BACK = 1

    /** 时间窗上限（小时，30 天） */
    const val MAX_HOURS_BACK = 720

    /** 默认时间窗（小时） */
    const val DEFAULT_HOURS_BACK = 24

    /** 返回条数下限 */
    const val MIN_LIMIT = 1

    /** 返回条数上限 */
    const val MAX_LIMIT = 50

    /** 默认返回条数 */
    const val DEFAULT_LIMIT = 20

    private const val MAX_MODULE_LENGTH = 64
    private const val MAX_KEYWORD_LENGTH = 128
    private const val MAX_USERNAME_LENGTH = 64

    data class QuerySpec(
        val auditType: AuditTypeEnum?,
        val action: AuditActionEnum?,
        val result: String?,
        val module: String?,
        val keyword: String?,
        val username: String?,
        val hoursBack: Int,
        val limit: Int
    )

    private val mapper = JsonMapper.builder().build()

    /**
     * @throws RuntimeException 输出结构非法
     */
    fun parse(raw: String): QuerySpec {
        val root = readObject(stripCodeFence(raw))
        return QuerySpec(
            auditType = parseEnum(root["audit_type"], AuditTypeEnum.entries) { it.code },
            action = parseEnum(root["action"], AuditActionEnum.entries) { it.code },
            result = parseString(root["result"])
                ?.uppercase()
                ?.takeIf { value -> AuditResultEnum.entries.any { it.code == value } },
            module = parseBounded(root["module"], MAX_MODULE_LENGTH),
            keyword = parseBounded(root["keyword"], MAX_KEYWORD_LENGTH),
            username = parseBounded(root["username"], MAX_USERNAME_LENGTH),
            hoursBack = parseIntOrNull(root["hours_back"])?.coerceIn(MIN_HOURS_BACK, MAX_HOURS_BACK)
                ?: DEFAULT_HOURS_BACK,
            limit = parseIntOrNull(root["limit"])?.coerceIn(MIN_LIMIT, MAX_LIMIT) ?: DEFAULT_LIMIT
        )
    }

    private inline fun <reified E : Enum<E>> parseEnum(value: Any?, entries: List<E>, code: (E) -> String): E? {
        val text = parseString(value)?.uppercase() ?: return null
        return entries.firstOrNull { code(it) == text }
    }

    private fun parseString(value: Any?): String? = (value as? String)?.trim()?.takeIf { it.isNotEmpty() }

    private fun parseBounded(value: Any?, maxLength: Int): String? =
        parseString(value)?.take(maxLength)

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
