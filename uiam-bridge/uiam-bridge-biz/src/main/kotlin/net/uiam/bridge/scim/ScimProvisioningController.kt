package net.uiam.bridge.scim

import org.springframework.dao.DataIntegrityViolationException
import org.springframework.http.HttpStatus
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.http.converter.HttpMessageNotReadableException
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PatchMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.servlet.support.ServletUriComponentsBuilder
import net.uiam.bridge.security.BridgeSourceGuard
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tech.zhenbei.unilibs.rest.problem.ProblemRegistry
import java.net.URI
import java.sql.SQLException

/** RFC 7643/7644 contract, scoped to a provisioner's bound identity source. */
@RestController
@RequestMapping(ScimIdentityProvisioning.BASE_PATH, produces = [SCIM_MEDIA_TYPE, MediaType.APPLICATION_JSON_VALUE])
internal class ScimProvisioningController(
    private val guard: BridgeSourceGuard,
    private val directory: ScimIdentityProvisioning,
) {
    @GetMapping("/ServiceProviderConfig")
    fun getConfiguration(@PathVariable("source_uuid") sourceUuid: String): Map<String, Any> {
        guard.requireScimSource(sourceUuid)
        return mapOf(
            "schemas" to listOf("urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"),
            "patch" to mapOf("supported" to true),
            "bulk" to mapOf("supported" to false, "maxOperations" to 0, "maxPayloadSize" to 0),
            "filter" to mapOf("supported" to true, "maxResults" to MAX_PAGE_SIZE),
            "changePassword" to mapOf("supported" to false),
            "sort" to mapOf("supported" to false),
            "etag" to mapOf("supported" to false),
            "authenticationSchemes" to listOf(mapOf(
                "type" to "oauthbearertoken", "name" to "OAuth 2.0 Bearer Token",
                "description" to "OAuth 2.0 client credentials bound to this source",
            )),
        )
    }

    @GetMapping("/ResourceTypes")
    fun resourceTypes(@PathVariable("source_uuid") sourceUuid: String): Map<String, Any> {
        guard.requireScimSource(sourceUuid)
        return discoveryList(resourceTypes.values)
    }

    @GetMapping("/ResourceTypes/{name}")
    fun getResourceType(@PathVariable("source_uuid") sourceUuid: String, @PathVariable name: String): Map<String, Any> {
        guard.requireScimSource(sourceUuid)
        return resourceTypes[name] ?: throw ScimFailure(404, null, "The resource type does not exist")
    }

    @GetMapping("/Schemas")
    fun schemas(@PathVariable("source_uuid") sourceUuid: String): Map<String, Any> {
        guard.requireScimSource(sourceUuid)
        return discoveryList(ScimSchemas.resources.values)
    }

    @GetMapping("/Schemas/{id}")
    fun schema(@PathVariable("source_uuid") sourceUuid: String, @PathVariable id: String): Map<String, Any> {
        guard.requireScimSource(sourceUuid)
        return ScimSchemas.resources[id] ?: throw ScimFailure(404, null, "The schema does not exist")
    }

    @GetMapping("/{collection:Users|Groups}")
    fun list(
        @PathVariable("source_uuid") sourceUuid: String,
        @PathVariable collection: String,
        @RequestParam(required = false) filter: String?,
        @RequestParam(defaultValue = "1") startIndex: Int,
        @RequestParam(defaultValue = "100") count: Int,
    ): Map<String, Any> = directory.list(
        guard.requireScimSource(sourceUuid), type(collection), filter, startIndex.coerceAtLeast(1), count.coerceIn(0, MAX_PAGE_SIZE),
    )

    @GetMapping("/{collection:Users|Groups}/{id}")
    fun get(
        @PathVariable("source_uuid") sourceUuid: String,
        @PathVariable collection: String,
        @PathVariable id: String,
    ) = resourceResponse(directory.get(guard.requireScimSource(sourceUuid), type(collection), id), collection)

    @PostMapping("/{collection:Users|Groups}", consumes = [SCIM_MEDIA_TYPE, MediaType.APPLICATION_JSON_VALUE])
    fun create(
        @PathVariable("source_uuid") sourceUuid: String,
        @PathVariable collection: String,
        @RequestBody request: Map<String, Any?>,
    ): ResponseEntity<Map<String, Any?>> {
        val created = directory.create(guard.requireScimSource(sourceUuid), type(collection), request)
        return resourceResponse(created, collection, created = true)
    }

    @PutMapping("/{collection:Users|Groups}/{id}", consumes = [SCIM_MEDIA_TYPE, MediaType.APPLICATION_JSON_VALUE])
    fun replace(
        @PathVariable("source_uuid") sourceUuid: String,
        @PathVariable collection: String,
        @PathVariable id: String,
        @RequestBody request: Map<String, Any?>,
    ) = resourceResponse(directory.update(guard.requireScimSource(sourceUuid), type(collection), id, request, patch = false), collection)

    @PatchMapping("/{collection:Users|Groups}/{id}", consumes = [SCIM_MEDIA_TYPE, MediaType.APPLICATION_JSON_VALUE])
    fun patch(
        @PathVariable("source_uuid") sourceUuid: String,
        @PathVariable collection: String,
        @PathVariable id: String,
        @RequestBody request: Map<String, Any?>,
    ) = resourceResponse(directory.update(guard.requireScimSource(sourceUuid), type(collection), id, request, patch = true), collection)

    @DeleteMapping("/{collection:Users|Groups}/{id}")
    fun delete(
        @PathVariable("source_uuid") sourceUuid: String,
        @PathVariable collection: String,
        @PathVariable id: String,
    ): ResponseEntity<Void> {
        directory.delete(guard.requireScimSource(sourceUuid), type(collection), id)
        return ResponseEntity.noContent().build()
    }

    @ExceptionHandler(ScimFailure::class)
    fun handleScimFailure(error: ScimFailure): ResponseEntity<Map<String, Any>> =
        scimError(error.status, error.scimType, error.message)

    @ExceptionHandler(ProblemException::class)
    fun handleBusinessFailure(error: ProblemException): ResponseEntity<Map<String, Any>> {
        val status = ProblemRegistry.statusForCode(error.code)
        val detail = when (status) {
            400 -> "The identity change was rejected"
            403 -> "This source cannot access or modify the resource"
            404 -> "The resource does not exist"
            409 -> "The identity change conflicts with an existing resource or ownership rule"
            else -> HttpStatus.resolve(status)?.reasonPhrase ?: "Request failed"
        }
        val scimType = when (error.code) {
            ErrorCodeEnum.RESOURCE_ALREADY_EXISTS.problemCode, ErrorCodeEnum.MEMBERSHIP_ALREADY_EXISTS.problemCode -> "uniqueness"
            else -> null
        }
        return scimError(status, scimType, detail)
    }

    @ExceptionHandler(HttpMessageNotReadableException::class)
    fun handleUnreadable(): ResponseEntity<Map<String, Any>> = scimError(400, "invalidSyntax", "Invalid SCIM JSON")

    @ExceptionHandler(DataIntegrityViolationException::class, org.jooq.exception.IntegrityConstraintViolationException::class)
    fun handleConstraintViolation(error: RuntimeException): ResponseEntity<Map<String, Any>> {
        // PostgreSQL emits unique_violation. MySQL reports duplicate entries under integrity_constraint_violation.
        val duplicate = generateSequence<Throwable>(error) { it.cause }.filterIsInstance<SQLException>().any {
            it.sqlState == "23505" || (it.sqlState == "23000" && it.errorCode == 1062)
        }
        if (!duplicate) throw error
        return scimError(409, "uniqueness", "A resource already reserves the requested identifier")
    }

    private fun resourceResponse(resource: Map<String, Any?>, collection: String, created: Boolean = false): ResponseEntity<Map<String, Any?>> {
        val requestUri = ServletUriComponentsBuilder.fromCurrentRequestUri()
        if (created) requestUri.pathSegment(resource.getValue("id").toString())
        val location: URI = requestUri.build().toUri()
        val response = if (created) ResponseEntity.created(location) else ResponseEntity.ok()
        val meta = mapOf("resourceType" to collection.removeSuffix("s"), "location" to location.toString())
        return response.header(HttpHeaders.CONTENT_LOCATION, location.toString())
            .contentType(MediaType.valueOf(SCIM_MEDIA_TYPE)).body(resource + ("meta" to meta))
    }

    private fun scimError(status: Int, scimType: String?, message: String?) =
        ResponseEntity.status(status).contentType(MediaType.valueOf(SCIM_MEDIA_TYPE)).body(
            buildMap<String, Any> {
                put("schemas", listOf(SCIM_ERROR))
                put("status", status.toString())
                scimType?.let { put("scimType", it) }
                message?.let { put("detail", it) }
            }
        )

    private fun type(collection: String) = if (collection == "Users") BridgeEntityType.USER else BridgeEntityType.GROUP

    private fun discoveryList(resources: Collection<Map<String, Any>>): Map<String, Any> =
        mapOf("schemas" to listOf(SCIM_LIST), "totalResults" to resources.size, "startIndex" to 1,
            "itemsPerPage" to resources.size, "Resources" to resources.toList())

    private fun resourceType(name: String, schema: String) = mapOf(
        "schemas" to listOf("urn:ietf:params:scim:schemas:core:2.0:ResourceType"),
        "id" to name, "name" to name, "endpoint" to ("/" + name + "s"), "schema" to schema,
    )

    private val resourceTypes = mapOf("User" to resourceType("User", SCIM_USER), "Group" to resourceType("Group", SCIM_GROUP))

    companion object {
        private const val MAX_PAGE_SIZE = 200
    }
}
