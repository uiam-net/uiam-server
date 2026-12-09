package net.uiam.server.e2e.scenarios

import net.uiam.server.e2e.bootstrap.E2eBootstrap
import net.uiam.server.e2e.support.E2eHttpClient
import net.uiam.server.e2e.support.E2eJson
import net.uiam.server.e2e.support.json
import net.uiam.server.e2e.support.text
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class ScimProvisioningScenario(
    private val http: E2eHttpClient,
    private val json: E2eJson,
    private val boot: E2eBootstrap,
) {
    fun provisionsWithinSourceAndDeactivatesUsers() {
        val tenant = boot.handles.tenantA
        val admin = boot.login(tenant.adminUsername, tenant.adminPassword)
        val headers = mapOf("X-Space-Id" to tenant.spaceUuid)
        val (sourceId, token) = createSource(tenant.spaceUuid, admin, headers)
        val (otherId, otherToken) = createSource(tenant.spaceUuid, admin, headers)
        val path = "/v1/bridge/sources/$sourceId/scim/v2"
        val other = "/v1/bridge/sources/$otherId/scim/v2"
        val accept = mapOf("Accept" to "application/scim+json")

        assertEquals(200, http.get("$path/ServiceProviderConfig", token, accept).status)
        val schema = http.get("$path/Schemas/urn:ietf:params:scim:schemas:core:2.0:User", token, accept)
        assertEquals(200, schema.status, schema.body)
        assertEquals("User", schema.json(json).text("name"))
        assertEquals(200, http.get("$path/ResourceTypes/Group", token, accept).status)
        assertEquals(403, http.get("$path/Users", otherToken, accept).status)
        assertEquals(403, http.get("/v1/bridge/sources/$sourceId/manifest", token).status)

        val created = http.postJson("$path/Users", mapOf(
            "schemas" to listOf("urn:ietf:params:scim:schemas:core:2.0:User"),
            "userName" to "scim-employee",
            "externalId" to "employee-23",
            "displayName" to "SCIM Employee",
            "emails" to listOf(mapOf("value" to "scim-employee@example.test", "primary" to true)),
        ), token, accept)
        assertEquals(201, created.status, created.body)
        assertEquals("application/scim+json", created.headers.firstValue("Content-Type").orElse(""))
        val userId = created.json(json).text("id").also { UUID.fromString(it) }
        val location = created.headers.firstValue("Location").orElseThrow()
        assertEquals(location, created.headers.firstValue("Content-Location").orElseThrow())
        assertEquals(location, created.json(json).get("meta").text("location"))
        assertEquals("scim-employee", created.json(json).text("userName"))
        assertEquals("employee-23", created.json(json).text("externalId"))
        assertEquals(404, http.get("$other/Users/$userId", otherToken, accept).status)
        assertEquals(409, http.postJson("$other/Users", mapOf("userName" to "SCIM-EMPLOYEE"), otherToken, accept).status)
        assertEquals(400, http.postJson("$path/Users", mapOf("userName" to "a".repeat(51)), token, accept).status)
        val duplicate = http.postJson("$path/Users", mapOf(
            "userName" to "another-user", "externalId" to "employee-23",
        ), token, accept)
        assertEquals(409, duplicate.status, duplicate.body)
        assertEquals("uniqueness", duplicate.json(json).text("scimType"))

        val found = http.get("$path/Users?filter=userName%20eq%20%22scim-employee%22", token, accept)
        assertEquals(200, found.status, found.body)
        assertEquals("1", found.json(json).text("totalResults"))
        assertEquals(userId, found.json(json).get("Resources").first().text("id"))
        val invalid = http.get("$path/Users?filter=unknown%20eq%20%22abc%22", token, accept)
        assertEquals(400, invalid.status, invalid.body)
        assertEquals("invalidFilter", invalid.json(json).text("scimType"))

        val wrongSourceGroup = http.postJson("$other/Groups", mapOf(
            "displayName" to "Invalid Group", "members" to listOf(mapOf("value" to userId)),
        ), otherToken, accept)
        assertEquals(404, wrongSourceGroup.status, wrongSourceGroup.body)
        assertEquals("0", http.get("$other/Groups", otherToken, accept).json(json).text("totalResults"))

        val group = http.postJson("$path/Groups", mapOf(
            "displayName" to "ERP Sales",
            "members" to listOf(mapOf("value" to userId)),
        ), token, accept)
        assertEquals(201, group.status, group.body)
        val groupId = group.json(json).text("id")
        assertEquals(userId, group.json(json).get("members").first().text("value"))

        val removed = http.patchJson("$path/Groups/$groupId", mapOf("Operations" to listOf(
            mapOf("op" to "remove", "path" to "members[value eq \"$userId\"]"),
        )), token, accept)
        assertEquals(200, removed.status, removed.body)
        assertTrue(removed.json(json).get("members").isEmpty())

        val disabled = http.patchJson("$path/Users/$userId", mapOf("Operations" to listOf(
            mapOf("op" to "replace", "path" to "active", "value" to false),
        )), token, accept)
        assertEquals(200, disabled.status, disabled.body)
        assertEquals("false", disabled.json(json).text("active"))
        assertEquals("SCIM Employee", disabled.json(json).text("displayName"))
        assertEquals(204, http.delete("$path/Users/$userId", token, accept).status)
        assertEquals(404, http.get("$path/Users/$userId", token, accept).status)
        val reserved = http.postJson("$path/Users", mapOf("userName" to "scim-employee"), token, accept)
        assertEquals(409, reserved.status, reserved.body)
        assertEquals("uniqueness", reserved.json(json).text("scimType"))
        val reservedEmail = http.postJson("$path/Users", mapOf(
            "userName" to "rehire",
            "emails" to listOf(mapOf("value" to "scim-employee@example.test", "primary" to true)),
        ), token, accept)
        assertEquals(409, reservedEmail.status, reservedEmail.body)
        assertEquals("uniqueness", reservedEmail.json(json).text("scimType"))

        val ownership = "/admv1/identity-sources/$sourceId"
        assertEquals(200, http.postJson("$ownership/sovereignty-transition", mapOf("target_mode" to "hybrid"), admin, headers).status)
        val claimed = http.postJson("$ownership/claim", mapOf("entity_type" to "group", "uuids" to listOf(groupId)), admin, headers)
        assertEquals(200, claimed.status, claimed.body)
        assertEquals("1", claimed.json(json).text("claimed"))
        assertEquals(409, http.delete("$path/Groups/$groupId", token, accept).status)
        assertEquals(200, http.get("$path/Groups/$groupId", token, accept).status)
    }

    private fun createSource(space: String, bearer: String, headers: Map<String, String>): Pair<String, String> {
        val response = http.postJson("/admv1/identity-sources", mapOf(
            "name" to "SCIM Directory",
            "type" to "scim",
            "code" to ("scim-" + UUID.randomUUID().toString().take(8)),
            "space_uuid" to space,
        ), bearer, headers)
        assertEquals(201, response.status, "Expected SCIM source and one-time credentials")
        val source = response.json(json)
        val credentials = assertNotNull(source.get("sidecar_credentials"))
        assertTrue(credentials.text("client_secret").isNotBlank())
        val issued = http.postForm("/oidc/token", mapOf("grant_type" to listOf("client_credentials")),
            basic = credentials.text("client_id") to credentials.text("client_secret"))
        assertEquals(200, issued.status, "The identity source must be able to authenticate")
        return source.text("id") to issued.json(json).text("access_token")
    }
}
