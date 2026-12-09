package net.uiam.authz.service.impl

import tools.jackson.databind.json.JsonMapper
import tools.jackson.module.kotlin.KotlinModule
import tools.jackson.module.kotlin.readValue

/** LLM 输出解析与白名单校验（纯函数；非法条目静默丢弃，JSON 不可解析则抛异常由调用方重试） */
object PermissionDescriptionResultParser {

    private val mapper: JsonMapper = JsonMapper.builder().addModule(KotlinModule.Builder().build()).build()

    private const val MIN_LENGTH = 2
    private const val MAX_LENGTH = 100

    private data class RawItem(val code: String? = null, val description: String? = null)
    private data class RawPayload(val items: List<RawItem> = emptyList())

    /** @return 校验通过的 code -> description（同一 code 首条胜出） */
    fun parse(raw: String, allowedCodes: Set<String>): Map<String, String> {
        val cleaned = raw.trim()
            .removePrefix("```json").removePrefix("```")
            .removeSuffix("```").trim()
        val payload: RawPayload = mapper.readValue(cleaned, RawPayload::class.java)
        val result = linkedMapOf<String, String>()
        for (item in payload.items) {
            val code = item.code?.trim().takeUnless { it.isNullOrEmpty() } ?: continue
            if (code !in allowedCodes || code in result) continue
            val description = item.description?.trim().takeUnless { it.isNullOrEmpty() } ?: continue
            if (description.length < MIN_LENGTH || description.length > MAX_LENGTH) continue
            result[code] = description
        }
        return result
    }
}
