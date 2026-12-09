package net.uiam.server.contract

/**
 * 去掉注释后的代码行，供源码守卫逐行匹配用。
 *
 * 识别行注释、跨行块注释、字符串字面量（转义引号、跨行的三引号原始串）与字符字面量；
 * 字符串内容原样保留（守卫要匹配的 `"error" to`、文案片段都在字符串里），只去掉注释。
 * 字符串里的 `//`（如 URL）或块注释起始符不是注释——朴素地按 `//` 截断会把同一行后面的代码吞掉，
 * 让守卫漏掉字符串之后的违规。
 */
internal object KotlinSourceLines {

    private enum class State { CODE, BLOCK_COMMENT, STRING, RAW_STRING }

    fun strip(source: List<String>): List<String> {
        val stripped = ArrayList<String>(source.size)
        var state = State.CODE
        source.forEach { raw ->
            val code = StringBuilder()
            var i = 0
            while (i < raw.length) {
                when (state) {
                    State.CODE -> {
                        val c = raw[i]
                        when {
                            c == '/' && raw.getOrNull(i + 1) == '/' -> i = raw.length
                            c == '/' && raw.getOrNull(i + 1) == '*' -> {
                                state = State.BLOCK_COMMENT
                                i += 2
                            }
                            c == '"' && raw.startsWith("\"\"\"", i) -> {
                                state = State.RAW_STRING
                                code.append("\"\"\"")
                                i += 3
                            }
                            c == '"' -> {
                                state = State.STRING
                                code.append(c)
                                i += 1
                            }
                            // 字符字面量：'"' 与 '\n' 两种形态，直接跳过，别让里面的引号开启字符串
                            c == '\'' && raw.getOrNull(i + 2) == '\'' -> {
                                code.append(raw, i, i + 3)
                                i += 3
                            }
                            c == '\'' && raw.getOrNull(i + 3) == '\'' -> {
                                code.append(raw, i, i + 4)
                                i += 4
                            }
                            else -> {
                                code.append(c)
                                i += 1
                            }
                        }
                    }
                    State.BLOCK_COMMENT -> if (raw[i] == '*' && raw.getOrNull(i + 1) == '/') {
                        state = State.CODE
                        i += 2
                    } else {
                        i += 1
                    }
                    State.STRING -> {
                        val c = raw[i]
                        code.append(c)
                        when {
                            c == '\\' -> {
                                raw.getOrNull(i + 1)?.let(code::append)
                                i += 2
                            }
                            c == '"' -> {
                                state = State.CODE
                                i += 1
                            }
                            else -> i += 1
                        }
                    }
                    State.RAW_STRING -> if (raw.startsWith("\"\"\"", i)) {
                        state = State.CODE
                        code.append("\"\"\"")
                        i += 3
                    } else {
                        code.append(raw[i])
                        i += 1
                    }
                }
            }
            // 普通字符串不允许裸换行：行尾仍在其中只可能是源码本身有误，回到代码态避免吞掉下一行
            if (state == State.STRING) state = State.CODE
            stripped += code.toString()
        }
        return stripped
    }
}
