package net.uiam.bridge.scim

/** Attributes projected by this provisioning service. */
internal object ScimSchemas {
    val resources = mapOf(
        SCIM_USER to schema(SCIM_USER, "User", listOf(
            attribute("userName", required = true, uniqueness = "server"),
            attribute("displayName"),
            attribute("active", type = "boolean"),
            attribute("emails", type = "complex", multiValued = true, subAttributes = listOf(
                attribute("value"),
                attribute("primary", type = "boolean"),
            )),
            attribute("name", type = "complex", returned = "never", subAttributes = listOf(
                attribute("formatted"), attribute("givenName"), attribute("familyName"),
            )),
        )),
        SCIM_GROUP to schema(SCIM_GROUP, "Group", listOf(
            attribute("displayName", required = true),
            attribute("members", type = "complex", multiValued = true, subAttributes = listOf(
                attribute("value", required = true, mutability = "immutable"),
                attribute("type", mutability = "immutable"),
            )),
        )),
    )

    private fun schema(id: String, name: String, attributes: List<Map<String, Any>>): Map<String, Any> =
        mapOf(
            "schemas" to listOf("urn:ietf:params:scim:schemas:core:2.0:Schema"),
            "id" to id,
            "name" to name,
            "attributes" to attributes,
            "meta" to mapOf("resourceType" to "Schema"),
        )

    private fun attribute(
        name: String,
        type: String = "string",
        required: Boolean = false,
        multiValued: Boolean = false,
        mutability: String = "readWrite",
        uniqueness: String = "none",
        returned: String = "default",
        subAttributes: List<Map<String, Any>> = emptyList(),
    ): Map<String, Any> = buildMap {
        put("name", name)
        put("type", type)
        put("required", required)
        put("multiValued", multiValued)
        put("caseExact", false)
        put("mutability", mutability)
        put("returned", returned)
        put("uniqueness", uniqueness)
        if (subAttributes.isNotEmpty()) put("subAttributes", subAttributes)
    }
}
