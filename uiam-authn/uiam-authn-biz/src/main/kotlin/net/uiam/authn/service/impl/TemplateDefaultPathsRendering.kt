package net.uiam.authn.service.impl

import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import tools.jackson.databind.node.StringNode
import org.slf4j.LoggerFactory
import java.net.URI

/**
 * 模板 default_paths 的 `{key}` 占位渲染（app-protocol-adapter Task 5/8 共享实现）。
 *
 * internal：同包的 [AppTemplateServiceImpl]（实例化时渲染写 customData/homeUrl + 派生注册
 * redirectUri）与 [TemplateVerifyService]（LINK 模板 launchUrl 探测、domain 归一化）复用
 * 同一份实现，不得复制出第二份会漂移的占位渲染（Task 8 Addendum 1；final review Fix A
 * 将 domain 归一化一并收敛到此处）。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */

/** 渲染产物：default_paths 整体 JSON 文本 + 可用的 launchUrl/redirectUri（缺失时为 null）。 */
internal data class RenderedTemplatePaths(
    val json: String,
    val launchUrl: String?,
    /** 渲染后的 redirectUri 原文（可能仍含占位符；是否可用由调用方判定）。 */
    val redirectUri: String? = null
)

private val log = LoggerFactory.getLogger("net.uiam.authn.service.impl.TemplateDefaultPathsRendering")

private val objectMapper = JsonMapper.builder().findAndAddModules().build()

/** `{key}` 占位符（键允许字母/数字/下划线/点/连字符） */
private val PLACEHOLDER = Regex("""\{([A-Za-z0-9_.-]+)\}""")

/**
 * 渲染模板 default_paths：`{key}` 占位用 `config` 替换，缺失/空白键保留占位符原样。
 * 坏 JSON 降级为 null（不渲染、不抛），launchUrl 仍是占位符时视为不可用（返回 null）。
 */
internal fun renderTemplateDefaultPaths(raw: String?, config: Map<String, String>): RenderedTemplatePaths? {
    if (raw.isNullOrBlank()) return null
    val node = try {
        objectMapper.readTree(raw)
    } catch (e: Exception) {
        log.warn("模板 default_paths 解析失败，跳过渲染: {}", e.message)
        return null
    }
    renderPlaceholders(node, config)
    val launchUrl = (node.get("launchUrl") as? StringNode)
        ?.takeIf { it.asString().isNotBlank() && !PLACEHOLDER.containsMatchIn(it.asString()) }
        ?.asString()
    val redirectUri = (node.get("redirectUri") as? StringNode)
        ?.takeIf { it.asString().isNotBlank() }
        ?.asString()
    return RenderedTemplatePaths(json = objectMapper.writeValueAsString(node), launchUrl = launchUrl, redirectUri = redirectUri)
}

/** 文本中是否仍有未渲染的 `{key}` 占位符（缺配置键时渲染器会保留原样）。 */
internal fun hasUnrenderedPlaceholder(text: String): Boolean = PLACEHOLDER.containsMatchIn(text)

/**
 * 归一化模板配置的 `domain` 值（TemplateVerifyService 探测与 AppTemplateServiceImpl 的
 * redirectUri 派生共用，单一来源防漂移）：trim 首尾空白与尾斜杠；无 scheme 自动补 `https://`；
 * 解析为含 host 的绝对 URL 才可用，缺失/非法返回 null。
 */
internal fun normalizeTemplateDomain(raw: String?): String? {
    val trimmed = raw?.trim()?.takeIf { it.isNotBlank() } ?: return null
    val withScheme = if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) trimmed else "https://$trimmed"
    val normalized = withScheme.trimEnd('/')
    return try {
        val uri = URI(normalized)
        if (uri.isAbsolute && !uri.host.isNullOrBlank()) normalized else null
    } catch (e: Exception) {
        null
    }
}

/** 递归把文本值中的 `{key}` 占位渲染为 config 值（容器继续下钻，其他标量不动）。 */
private fun renderPlaceholders(node: JsonNode, config: Map<String, String>) {
    when {
        node.isObject -> {
            val fields = node.propertyNames().toList()
            fields.forEach { key ->
                val value = node.get(key)
                if (value.isString) {
                    (node as ObjectNode).put(key, renderText(value.asString(), config))
                } else {
                    renderPlaceholders(value, config)
                }
            }
        }

        node.isArray -> {
            for (i in 0 until node.size()) {
                val element = node.get(i)
                if (element.isString) {
                    (node as ArrayNode).set(i, StringNode.valueOf(renderText(element.asString(), config)))
                } else {
                    renderPlaceholders(element, config)
                }
            }
        }
    }
}

/** `{key}` → config 值；键缺失/值为空白时保留占位符原样（`$` 等替换特殊字符安全）。 */
private fun renderText(text: String, config: Map<String, String>): String =
    PLACEHOLDER.replace(text) { match ->
        config[match.groupValues[1]]?.takeIf { it.isNotBlank() } ?: match.value
    }
