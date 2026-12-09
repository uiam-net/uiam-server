package net.uiam.core.ai

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class OpenAiCompatibleLlmClientTest {

    private val client = OpenAiCompatibleLlmClient(
        LlmProperties(enabled = true, apiKey = "test-key", model = "test-model")
    )

    @Test
    fun `request body should carry system and user messages with json mode`() {
        val body = client.buildRequestBody(
            LlmChatRequest(system = "SYS", user = "USER", jsonMode = true, temperature = 0.2, maxTokens = 512)
        )
        assertEquals("test-model", body["model"])
        @Suppress("UNCHECKED_CAST")
        val messages = body["messages"] as List<Map<String, String>>
        assertEquals(listOf("system" to "SYS", "user" to "USER"), messages.map { it["role"] to it["content"] })
        assertEquals(0.2, body["temperature"])
        assertEquals(512, body["max_tokens"])
        assertEquals(mapOf("type" to "json_object"), body["response_format"])
    }

    @Test
    fun `request body should omit response_format when json mode off`() {
        val body = client.buildRequestBody(LlmChatRequest(system = "S", user = "U", jsonMode = false))
        assertTrue(!body.containsKey("response_format"))
    }

    @Test
    fun `parse content should extract choices0 message content`() {
        val raw = """{"choices":[{"message":{"role":"assistant","content":"{\"items\":[]}"}}]}"""
        assertEquals("""{"items":[]}""", client.parseContent(raw))
    }

    @Test
    fun `parse content should reject payload without choices`() {
        assertThrows(IllegalStateException::class.java) { client.parseContent("""{"error":"boom"}""") }
    }
}
