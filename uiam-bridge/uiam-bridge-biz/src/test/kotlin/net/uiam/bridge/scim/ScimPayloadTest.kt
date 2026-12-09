package net.uiam.bridge.scim

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import kotlin.test.assertEquals

class ScimPayloadTest {
    @Test
    fun `patch retains unspecified data and allows false active`() {
        val result = ScimPayload.patch(
            mapOf("userName" to "alice", "active" to true, "displayName" to "Alice"),
            mapOf("Operations" to listOf(mapOf("op" to "Replace", "value" to mapOf("active" to false)))),
        )
        assertEquals(mapOf("userName" to "alice", "active" to false, "displayName" to "Alice"), result)
    }

    @Test
    fun `group member patch adds and removes individual values`() {
        val result = ScimPayload.patch(
            mapOf("members" to listOf(mapOf("value" to "old"), mapOf("value" to "keep"))),
            mapOf("Operations" to listOf(
                mapOf("op" to "remove", "path" to "members[value eq \"old\"]"),
                mapOf("op" to "add", "path" to "members", "value" to listOf(mapOf("value" to "new"))),
            )),
        )
        assertEquals(listOf(mapOf("value" to "keep"), mapOf("value" to "new")), result["members"])
    }

    @Test
    fun `patch cannot supply another resource id`() {
        val error = assertThrows<ScimFailure> {
            ScimPayload.patch(emptyMap(), mapOf("Operations" to listOf(
                mapOf("op" to "replace", "path" to "id", "value" to "other"),
            )))
        }
        assertEquals("mutability", error.scimType)
    }
}
