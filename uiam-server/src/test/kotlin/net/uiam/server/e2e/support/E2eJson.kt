package net.uiam.server.e2e.support

import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper

/**
 * E2E 响应 JSON 解析与树断言辅助（Jackson 3 / snake_case wire）。
 */
class E2eJson(
    private val mapper: ObjectMapper,
) {
    fun parse(body: String?): JsonNode {
        if (body.isNullOrBlank()) {
            throw AssertionError("响应体为空，无法解析为 JSON")
        }
        return mapper.readTree(body)
    }
}

fun JsonNode.text(path: String): String {
    var current: JsonNode = this
    for (segment in path.split(".")) {
        val next = if (current.isArray) {
            val idx = segment.toIntOrNull()
                ?: throw AssertionError("JSON 路径 '$path' 在数组处遇到非数字下标 '$segment'，实际内容: $this")
            current.get(idx)
        } else {
            current.get(segment)
        }
        if (next == null || next.isMissingNode || next.isNull) {
            throw AssertionError("JSON 路径 '$path' 缺失或为 null（段 '$segment'），实际内容: $this")
        }
        current = next
    }
    return when {
        current.isString -> current.stringValue()
        current.isBoolean -> current.booleanValue().toString()
        current.isNumber -> current.numberValue().toString()
        else -> current.toString()
    }
}

fun E2eHttpClient.Resp.json(json: E2eJson): JsonNode = json.parse(body)

fun E2eHttpClient.Resp.problemCode(json: E2eJson): String = json(json).text("code")

fun findByCode(node: JsonNode, code: String): JsonNode? {
    if (node.isObject) {
        val codeNode = node.get("code")
        if (codeNode != null && codeNode.isString && codeNode.stringValue() == code) {
            return node
        }
        for ((_, child) in node.properties()) {
            findByCode(child, code)?.let { return it }
        }
    } else if (node.isArray) {
        for (child in node) {
            findByCode(child, code)?.let { return it }
        }
    }
    return null
}
