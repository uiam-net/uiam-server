package net.uiam.agent.service.impl

import tools.jackson.databind.json.JsonMapper
import tools.jackson.module.kotlin.KotlinModule
import tools.jackson.module.kotlin.readValue

/** LLM 输出解析与白名单校验（纯函数；非法条目静默丢弃，JSON 不可解析则抛异常由调用方重试） */
object AgentToolDescriptionResultParser {

    private val mapper: JsonMapper = JsonMapper.builder().addModule(KotlinModule.Builder().build()).build()

    private data class RawItem(val name: String? = null, val description: String? = null)
    private data class RawPayload(val items: List<RawItem> = emptyList())

    /** @return 校验通过的 name -> description（同一 name 首条胜出） */
    fun parse(raw: String, allowedNames: Set<String>): Map<String, String> {
        val cleaned = raw.trim()
            .removePrefix("```json").removePrefix("```")
            .removeSuffix("```").trim()
        val payload: RawPayload = mapper.readValue(cleaned, RawPayload::class.java)
        val result = linkedMapOf<String, String>()
        for (item in payload.items) {
            val name = item.name?.trim().takeUnless { it.isNullOrEmpty() } ?: continue
            if (name !in allowedNames || name in result) continue
            val description = item.description?.trim().takeUnless { it.isNullOrEmpty() } ?: continue
            if (description.length !in MIN_LENGTH..MAX_LENGTH) continue
            result[name] = description
        }
        return result
    }

    private const val MIN_LENGTH = 2
    private const val MAX_LENGTH = 100
}
