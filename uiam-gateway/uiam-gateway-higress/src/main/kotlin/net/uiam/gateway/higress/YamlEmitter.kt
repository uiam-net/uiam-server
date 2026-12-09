package net.uiam.gateway.higress

/**
 * 微型确定性 YAML emitter（仅覆盖适配器输出的形态：Map/List/String/Int/Boolean/null/Plain）。
 * 规则：Map 按迭代序输出；键原样输出（不带引号）；String 一律双引号并转义 \\ " \n \r \t；
 * [Plain] 为唯一例外——原样输出不加引号（供 Higress 插件 schema 的固定枚举值使用，
 * 如 ext-auth 的 endpoint_mode: forward_auth / request_method: POST，对应适配器测试断言）；
 * 2 空格缩进；顶层不带缩进；list 项内首个 map 键紧跟 "- " 之后的列对齐。
 * 确定性是硬要求：同输入两次输出逐字节一致（Map 迭代序由 LinkedHashMap 插入序保证，
 * 不依赖任何随机/哈希序）。
 *
 * 说明：控制流与计划中的 emitter 草稿不同（草稿的键引号与非局部 return 与 Step 2/6
 * 测试断言冲突），按 brief 约定以测试断言为输出契约重写内部结构。
 */
internal object Yaml {

    /** 原样（plain style、不加引号不转义）输出的标量——仅限固定的安全枚举值，不得携带引号/换行等特殊字符。 */
    data class Plain(val value: String) {
        init {
            require(!value.contains('"') && !value.contains('\n') && !value.contains('\\')) {
                "Plain 仅限无引号/换行/反斜杠的明文标量: $value"
            }
        }
    }

    fun emit(value: Any?): String = buildString {
        when (value) {
            is Map<*, *> -> if (value.isEmpty()) append("{}\n") else emitMap(value, 0)
            is List<*> -> if (value.isEmpty()) append("[]\n") else emitList(value, 0)
            else -> append(scalar(value)).append('\n')
        }
    }.toString()

    /**
     * 按迭代序输出 Map；[firstInline] = 首个键已由调用方（list 项 "- " 之后）定位，不补缩进。
     * 每个标量条目以 '\n' 结尾，后续条目不再补换行，避免空行。
     */
    private fun StringBuilder.emitMap(map: Map<*, *>, indent: Int, firstInline: Boolean = false) {
        val pad = " ".repeat(indent)
        map.entries.forEachIndexed { i, (k, v) ->
            if (i > 0 || !firstInline) append(pad)
            append(key(k)).append(":")
            when (v) {
                is Map<*, *> -> if (v.isEmpty()) append(" {}\n") else { append('\n'); emitMap(v, indent + 2) }
                is List<*> -> if (v.isEmpty()) append(" []\n") else { append('\n'); emitList(v, indent + 2) }
                else -> append(' ').append(scalar(v)).append('\n')
            }
        }
    }

    private fun StringBuilder.emitList(list: List<*>, indent: Int, firstInline: Boolean = false) {
        val pad = " ".repeat(indent)
        list.forEachIndexed { i, v ->
            if (i > 0 || !firstInline) append(pad)
            append("- ")
            when (v) {
                is Map<*, *> -> if (v.isEmpty()) append("{}\n") else emitMap(v, indent + 2, firstInline = true)
                is List<*> -> if (v.isEmpty()) append("[]\n") else emitList(v, indent + 2, firstInline = true)
                else -> append(scalar(v)).append('\n')
            }
        }
    }

    private fun key(k: Any?): String = k?.toString() ?: "null"

    private fun scalar(v: Any?): String = when (v) {
        null -> "null"
        is Plain -> v.value
        is Int, is Long, is Boolean -> v.toString()
        is String -> "\"" + v.replace("\\", "\\\\").replace("\"", "\\\"")
            .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t") + "\""
        else -> "\"" + v.toString() + "\""
    }
}
