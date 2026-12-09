package net.uiam.job.support

/**
 * CRON 表达式归一 + 粗检（对齐 job-center 规格 §5.1）：
 * 纯 Kotlin 无 Quartz 依赖——任务中心只做存库前的低成本拦截，Quartz 终审在
 * reconciler 侧（非法 cron 存库后 WARN 跳过 + next_fire_at 空，console 可见）。
 *
 * 归一逻辑与 unilibs-job-starter 的 `SchedulerManager#normalizeCron` 一致：
 * trim；段数须为 6（秒 分 时 日 月 周）或 7（带年）；dom 与 dow 同时为 `*` 时把
 * dow 置 `?`（Quartz 要求二者至多一个为具体值）；其余原样返回。
 * 粗检叠加段字符集白名单 `0-9 , - * / ? # L`：英文月/星期缩写与 W 一概拒绝，
 * 语义级校验留给 Quartz 终审兜底。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
object JobCronValidator {

    /** 6/7 段 cron 中 day-of-month 的段下标（秒 分 时 日 月 周 [年]） */
    private const val DAY_OF_MONTH_INDEX = 3

    /** 6/7 段 cron 中 day-of-week 的段下标 */
    private const val DAY_OF_WEEK_INDEX = 5

    /** 段内允许字符：数字与 Quartz 语法符号 */
    private const val ALLOWED_SEGMENT_CHARS = "0123456789,-*/?#L"

    /**
     * 校验并归一 CRON 表达式。
     *
     * @return 归一后的表达式（dom/dow 双 `*` 时 dow 已置 `?`）
     * @throws IllegalArgumentException 段数非 6/7、空白，或段内含白名单外字符
     */
    fun normalizeAndValidate(cron: String): String {
        val trimmed = cron.trim()
        val segments = trimmed.split(Regex("\\s+"))

        if (segments.size != 6 && segments.size != 7) {
            throw IllegalArgumentException(
                "CRON 表达式段数须为 6 或 7（秒 分 时 日 月 周 [年]），实际 ${segments.size} 段：$trimmed"
            )
        }

        segments.forEachIndexed { index, segment -> assertSegment(index, segment, trimmed) }

        // dom 与 dow 同时 * 时 dow 置 ?，两者语义等价（任一天），Quartz 只接受这种写法
        if (segments[DAY_OF_MONTH_INDEX] == "*" && segments[DAY_OF_WEEK_INDEX] == "*") {
            val normalized = segments.toMutableList()
            normalized[DAY_OF_WEEK_INDEX] = "?"
            return normalized.joinToString(" ")
        }
        return trimmed
    }

    private fun assertSegment(index: Int, segment: String, whole: String) {
        for (c in segment) {
            if (ALLOWED_SEGMENT_CHARS.indexOf(c) >= 0) {
                continue
            }
            if (c.isLetter()) {
                throw IllegalArgumentException(
                    "CRON 第 ${index + 1} 段不支持英文缩写 '$c'（不支持月/星期英文名如 JAN/MON、日 W 后缀；请用数字），整段：$segment，表达式：$whole"
                )
            }
            throw IllegalArgumentException(
                "CRON 第 ${index + 1} 段含不支持字符 '$c'（仅允许数字与 , - * / ? # L），整段：$segment，表达式：$whole"
            )
        }
    }
}
