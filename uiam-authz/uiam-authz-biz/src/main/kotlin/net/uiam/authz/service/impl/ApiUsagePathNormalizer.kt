package net.uiam.authz.service.impl

/**
 * API 路径模板化（纯函数，api-usage-tracking S2）。
 *
 * 把路径中的数字段与 UUID 形段替换为 {id}（/admv1/users/123 → /admv1/users/{id}），
 * 防止按资源 id 的基数爆炸；结果截断到列宽上限。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
object ApiUsagePathNormalizer {

    /** path 列宽（VARCHAR(255)） */
    const val MAX_PATH_LENGTH = 255

    private val NUMERIC_SEGMENT = Regex("^\\d+$")
    private val UUID_SEGMENT = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

    fun normalize(path: String): String {
        val template = path.split('/')
            .joinToString("/") { segment ->
                when {
                    segment.isEmpty() -> segment
                    NUMERIC_SEGMENT.matches(segment) || UUID_SEGMENT.matches(segment) -> "{id}"
                    else -> segment
                }
            }
        return template.take(MAX_PATH_LENGTH)
    }
}
