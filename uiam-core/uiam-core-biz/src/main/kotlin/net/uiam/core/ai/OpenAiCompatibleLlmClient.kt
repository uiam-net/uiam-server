package net.uiam.core.ai

import org.slf4j.LoggerFactory
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.http.client.SimpleClientHttpRequestFactory
import org.springframework.stereotype.Component
import org.springframework.web.client.RestClient
import tools.jackson.databind.json.JsonMapper
import java.time.Duration

/** OpenAI 兼容 /chat/completions 客户端（RestClient + 显式超时，仿 WebhookServiceImpl） */
@Component
class OpenAiCompatibleLlmClient(
    private val properties: LlmProperties
) : LlmChatClient {

    private val logger = LoggerFactory.getLogger(OpenAiCompatibleLlmClient::class.java)

    private val restClient: RestClient by lazy {
        val factory = SimpleClientHttpRequestFactory().apply {
            setConnectTimeout(Duration.ofMillis(properties.timeoutMs.toLong().coerceAtLeast(1000)))
            setReadTimeout(Duration.ofMillis(properties.timeoutMs.toLong().coerceAtLeast(1000)))
        }
        RestClient.builder()
            .baseUrl(properties.baseUrl)
            .defaultHeader(HttpHeaders.AUTHORIZATION, "Bearer ${properties.apiKey}")
            .requestFactory(factory)
            .build()
    }

    override fun complete(request: LlmChatRequest): LlmChatResponse {
        val raw = restClient.post()
            .uri("/chat/completions")
            .contentType(MediaType.APPLICATION_JSON)
            .body(buildRequestBody(request))
            .retrieve()
            .body(String::class.java)
        return LlmChatResponse(content = parseContent(raw ?: ""))
    }

    internal fun buildRequestBody(request: LlmChatRequest): Map<String, Any?> {
        val body = linkedMapOf<String, Any?>(
            "model" to properties.model,
            "messages" to listOf(
                linkedMapOf("role" to "system", "content" to request.system),
                linkedMapOf("role" to "user", "content" to request.user)
            ),
            "temperature" to request.temperature,
            "max_tokens" to request.maxTokens
        )
        if (request.jsonMode) {
            body["response_format"] = linkedMapOf("type" to "json_object")
        }
        return body
    }

    internal fun parseContent(rawJson: String): String {
        val root = mapper.readTree(rawJson)
        val content = root.get("choices")?.get(0)?.get("message")?.get("content")?.asString()
            ?: throw IllegalStateException("LLM 响应缺少 choices[0].message.content: ${rawJson.take(200)}")
        return content
    }

    private val mapper: JsonMapper = JsonMapper.builder().build()
}
