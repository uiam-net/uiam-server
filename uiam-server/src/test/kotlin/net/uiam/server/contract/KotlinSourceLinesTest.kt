package net.uiam.server.contract

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

/**
 * [KotlinSourceLines.strip] 的边界：字符串里的 `//` 与块注释起始符不是注释，字符字面量里的引号不开启字符串。
 * 守卫靠它逐行匹配，这里吞掉一段代码，守卫就漏一处违规。
 */
class KotlinSourceLinesTest {

    @Test
    fun `line and block comments are removed`() {
        val stripped = KotlinSourceLines.strip(
            listOf(
                "val a = 1 // trailing",
                "/* one line */ val b = 2",
                "/**",
                " * 文档里提到 ResponseEntity.status(404) 不算",
                " */",
                "val c = 3",
            )
        )

        assertEquals(listOf("val a = 1 ", " val b = 2", "", "", "", "val c = 3"), stripped)
    }

    @Test
    fun `slashes inside a string literal are not comments`() {
        val line = """val url = "http://uiam:8081/v1/decisions"; require(url.isNotBlank()) { "bad url" }"""

        assertEquals(listOf(line), KotlinSourceLines.strip(listOf(line)))
        assertEquals(
            listOf("""val s = "/* not a comment */"; check(x)"""),
            KotlinSourceLines.strip(listOf("""val s = "/* not a comment */"; check(x)""")),
        )
    }

    @Test
    fun `a double quote inside a char literal does not open a string`() {
        val line = """require(!v.contains('"') && !v.contains('\n')) { "plain only" }"""

        assertEquals(listOf(line), KotlinSourceLines.strip(listOf(line)))
    }

    @Test
    fun `escaped quote inside a string keeps the string open`() {
        val line = """val s = "a \" // b"; require(x)"""

        assertEquals(listOf(line), KotlinSourceLines.strip(listOf(line)))
    }

    @Test
    fun `raw string keeps its content and slashes inside it are not comments`() {
        val stripped = KotlinSourceLines.strip(
            listOf(
                "val html = \"\"\"",
                "<p>// not a comment /* nor this */</p>",
                "\"\"\"",
                "// TODO(是注释)",
                "fun after() = TODO(\"真正的违规\")",
            )
        )

        assertEquals(
            listOf("val html = \"\"\"", "<p>// not a comment /* nor this */</p>", "\"\"\"", "", "fun after() = TODO(\"真正的违规\")"),
            stripped,
        )
    }
}
