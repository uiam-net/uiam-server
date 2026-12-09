package net.uiam.gateway.higress

import kotlin.test.Test
import kotlin.test.assertEquals

class YamlEmitterTest {

    @Test
    fun `nested map and list render with two space indent`() {
        val yaml = Yaml.emit(
            linkedMapOf(
                "a" to 1,
                "list" to listOf("x", "y"),
                "nested" to linkedMapOf("b" to true),
            )
        )
        assertEquals("a: 1\nlist:\n  - \"x\"\n  - \"y\"\nnested:\n  b: true\n", yaml)
    }

    @Test
    fun `strings are double quoted and escaped`() {
        val yaml = Yaml.emit(linkedMapOf("k" to "he said \"hi\"\nline2\\path"))
        assertEquals("k: \"he said \\\"hi\\\"\\nline2\\\\path\"\n", yaml)
    }

    @Test
    fun `list of maps renders dash items`() {
        val yaml = Yaml.emit(
            linkedMapOf("consumers" to listOf(linkedMapOf("name" to "uiam-issued")))
        )
        assertEquals("consumers:\n  - name: \"uiam-issued\"\n", yaml)
    }
}
