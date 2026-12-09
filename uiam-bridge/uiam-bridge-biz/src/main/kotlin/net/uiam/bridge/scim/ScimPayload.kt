package net.uiam.bridge.scim

import java.util.Locale

internal const val SCIM_MEDIA_TYPE = "application/scim+json"
internal const val SCIM_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
internal const val SCIM_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
internal const val SCIM_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
internal const val SCIM_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"

class ScimFailure(val status: Int, val scimType: String?, message: String) : RuntimeException(message)

internal object ScimPayload {
    val userAttributes = setOf("userName", "displayName", "active", "emails", "externalId", "name")
    val groupAttributes = setOf("displayName", "externalId", "members")
    private val memberPath = Regex("""members\[\s*value\s+eq\s+"([^"]+)"\s*]""", RegexOption.IGNORE_CASE)

    fun patch(
        current: Map<String, Any?>,
        request: Map<String, Any?>,
        allowed: Set<String> = userAttributes + groupAttributes,
    ): Map<String, Any?> {
        val operations = request["Operations"] as? List<*>
            ?: invalid("invalidSyntax", "Operations must be an array")
        if (operations.isEmpty() || operations.size > 100) invalid("invalidSyntax", "Operations must contain 1 to 100 entries")
        val result = current.toMutableMap()
        operations.forEach { raw ->
            val change = raw as? Map<*, *> ?: invalid("invalidSyntax", "Invalid PATCH operation")
            val op = (change["op"] as? String)?.lowercase(Locale.ROOT)
            if (op !in setOf("add", "replace", "remove")) invalid("invalidSyntax", "Unsupported PATCH operation")
            val path = change["path"] as? String
            if (path == null) {
                if (op == "remove") invalid("noTarget", "Remove requires a path")
                val values = change["value"] as? Map<*, *> ?: invalid("invalidValue", "Expected an object as PATCH value")
                values.forEach { (key, value) ->
                    apply(result, key as? String ?: invalid("invalidPath", "Invalid attribute"), op, value, allowed)
                }
            } else {
                apply(result, path, op, change["value"], allowed)
            }
        }
        return result
    }

    private fun apply(state: MutableMap<String, Any?>, path: String, op: String?, value: Any?, allowed: Set<String>) {
        val memberId = memberPath.matchEntire(path)?.groupValues?.get(1)
        if (memberId != null && "members" in allowed && op == "remove") {
            state["members"] = members(state["members"]).filterNot { it == memberId }.map { mapOf("value" to it) }
            return
        }
        if (path.equals("id", true) || path.equals("meta", true)) invalid("mutability", "Attribute is read-only")
        val field = allowed.firstOrNull { it.equals(path, ignoreCase = true) }
            ?: invalid("invalidPath", "Unsupported attribute path")
        if (field == "name") {
            state["displayName"] = if (op == "remove") null else displayName(mapOf("name" to value))
        } else if (field == "members" && op == "add") {
            state[field] = (members(state[field]) + members(value)).distinct().map { mapOf("value" to it) }
        } else {
            state[field] = if (op == "remove") null else value
        }
    }

    fun members(value: Any?): List<String> {
        if (value == null) return emptyList()
        return objects(value, "members").map { item ->
            if (item["type"] != null && !(item["type"] as? String).equals("User", ignoreCase = true)) {
                invalid("invalidValue", "Only User resources can be group members")
            }
            text(item["value"], "members.value", 36) ?: invalid("invalidValue", "Member value is required")
        }.distinct()
    }

    fun email(value: Any?): String? {
        if (value == null) return null
        val addresses = objects(value, "emails")
        return (addresses.firstOrNull { it["primary"] == true } ?: addresses.firstOrNull())?.let {
            text(it["value"], "emails.value", 254) ?: invalid("invalidValue", "Email value is required")
        }
    }

    fun displayName(payload: Map<String, Any?>): String? {
        if ("displayName" in payload) return text(payload["displayName"], "displayName", 100)
        val name = payload["name"] as? Map<*, *> ?: return null
        return text(name["formatted"], "name.formatted", 100)
            ?: listOfNotNull(
                text(name["givenName"], "name.givenName", 100),
                text(name["familyName"], "name.familyName", 100),
            ).joinToString(" ").takeIf { it.isNotEmpty() }?.let { text(it, "name", 100) }
    }

    private fun objects(value: Any?, field: String): List<Map<*, *>> {
        val list = value as? List<*> ?: invalid("invalidValue", "$field must be an array")
        if (list.size > 1000) invalid("tooMany", "$field contains too many values")
        return list.map { it as? Map<*, *> ?: invalid("invalidValue", "$field must contain objects") }
    }

    fun text(value: Any?, field: String, maxLength: Int): String? {
        if (value == null) return null
        return (value as? String)?.takeIf { it.isNotBlank() && it.length <= maxLength }
            ?: invalid("invalidValue", "$field must be a non-empty string of at most $maxLength characters")
    }

    fun invalid(type: String, detail: String): Nothing = throw ScimFailure(400, type, detail)
}
