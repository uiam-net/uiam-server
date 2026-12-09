package net.uiam.core.ai

/** 单轮文本生成请求（IAM 内部生成场景：无多轮、无流式） */
data class LlmChatRequest(
    val system: String,
    val user: String,
    /** OpenAI 兼容 JSON mode（要求 system 提示词含 "JSON" 字样） */
    val jsonMode: Boolean = true,
    val temperature: Double = 0.3,
    val maxTokens: Int = 2048
)

data class LlmChatResponse(val content: String)

/** LLM 文本生成抽象：供应商无关；P1 唯一实现为 OpenAI 兼容协议 */
interface LlmChatClient {
    fun complete(request: LlmChatRequest): LlmChatResponse
}
