package net.uiam.authz.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class PermissionDescriptionResultParserTest {

    @Test
    fun `should parse valid items within allowed codes`() {
        val raw = """{"items":[{"code":"a:b","description":"创建 A 的权限"},{"code":"c:d","description":"删除 C 的权限"}]}"""
        val result = PermissionDescriptionResultParser.parse(raw, allowedCodes = setOf("a:b", "c:d"))
        assertEquals("创建 A 的权限", result["a:b"])
        assertEquals(2, result.size)
    }

    @Test
    fun `should drop unknown code blank and duplicates first-wins`() {
        val longDescription = "长".repeat(101)
        val raw = """
            {"items":[
              {"code":"a:b","description":"第一条"},
              {"code":"a:b","description":"第二条"},
              {"code":"x:y","description":"不在白名单"},
              {"code":"c:d","description":"   "},
              {"code":"e:f","description":"$longDescription"}
            ]}
        """.trimIndent()
        val result = PermissionDescriptionResultParser.parse(raw, allowedCodes = setOf("a:b", "c:d", "e:f"))
        assertEquals(mapOf("a:b" to "第一条"), result)
    }

    @Test
    fun `should tolerate markdown fenced json`() {
        val raw = "```json\n{\"items\":[{\"code\":\"a:b\",\"description\":\"描述\"}]}\n```"
        val result = PermissionDescriptionResultParser.parse(raw, allowedCodes = setOf("a:b"))
        assertTrue(result.containsKey("a:b"))
    }

    @Test
    fun `should throw on malformed json`() {
        assertThrows(RuntimeException::class.java) {
            PermissionDescriptionResultParser.parse("not-json", allowedCodes = setOf("a:b"))
        }
    }
}
