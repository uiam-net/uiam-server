package net.uiam.core.ai

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component

@Component
@ConfigurationProperties(prefix = "uiam.ai.llm")
data class LlmProperties(
    /** 总开关：false 时 AI 功能优雅降级（AI_NOT_CONFIGURED），console 隐藏入口 */
    var enabled: Boolean = false,
    /** OpenAI 兼容 base url（含版本前缀，如 https://api.deepseek.com） */
    var baseUrl: String = "https://api.deepseek.com",
    var apiKey: String = "",
    var model: String = "deepseek-chat",
    var timeoutMs: Int = 30_000,
    /** 单次 LLM 调用内最多条目数（一批权限一条请求） */
    var maxBatchSize: Int = 10,
    var temperature: Double = 0.3
)
