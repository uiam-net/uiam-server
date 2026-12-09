package net.uiam.bridge.scim

import org.springframework.stereotype.Service
import net.uiam.authn.service.ISubjectTokenRevocationService
import net.uiam.bridge.sync.BridgeBindingSupport
import net.uiam.bridge.sync.BridgeSyncRunner
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.dept.domain.req.CreateUserGroupReq
import net.uiam.dept.domain.req.UpdateUserGroupReq
import net.uiam.dept.repository.UserGroupRepository
import net.uiam.dept.service.IUserGroupService
import java.time.OffsetDateTime
import java.util.Locale
import java.util.UUID

@Service
internal class ScimIdentityProvisioning(
    private val runner: BridgeSyncRunner,
    private val sources: IdentitySourceRepository,
    private val bindings: IdentitySourceBindingRepository,
    private val bindingSupport: BridgeBindingSupport,
    private val memberships: MembershipRepository,
    private val membershipProfiles: IMembershipInternalService,
    private val membershipLifecycle: IMembershipBaseService,
    private val tokenRevocation: ISubjectTokenRevocationService,
    private val groups: UserGroupRepository,
    private val groupService: IUserGroupService,
    private val directory: ScimDirectoryRepository,
) {
    fun list(source: IdentitySourceEntity, type: BridgeEntityType, filter: String?, start: Int, count: Int) =
        runner.inSyncTransaction(source) {
            val page = directory.list(source, type, filter, start, count)
            val byId = bindings.findByUuids(sourceId(source), type, page.ids).associateBy { it.uuid }
            val resources = page.ids.mapNotNull { id -> byId[id]?.let { resource(source, type, it) } }
            mapOf("schemas" to listOf(SCIM_LIST), "totalResults" to page.total, "startIndex" to start,
                "itemsPerPage" to resources.size, "Resources" to resources)
        }

    fun get(source: IdentitySourceEntity, type: BridgeEntityType, id: String): Map<String, Any?> =
        runner.inSyncTransaction(source) { resource(source, type, findBinding(source, type, id)) }

    fun create(source: IdentitySourceEntity, type: BridgeEntityType, input: Map<String, Any?>): Map<String, Any?> =
        write(source) { locked ->
            val key = externalKey(input["externalId"])
            if (bindingSupport.findByExternalId(locked, type, key) != null) duplicate()
            val internalId = if (type == BridgeEntityType.USER) createUser(locked, input) else createGroup(input)
            val binding = bindingSupport.insertBinding(locked, type, key, internalId, bindingSupport.payloadHash(input))
            if (type == BridgeEntityType.GROUP) replaceMembers(locked, binding, ScimPayload.members(input["members"]))
            resource(locked, type, binding)
        }

    fun update(
        source: IdentitySourceEntity,
        type: BridgeEntityType,
        id: String,
        input: Map<String, Any?>,
        patch: Boolean,
    ): Map<String, Any?> = write(source) { locked ->
        val binding = writableBinding(locked, type, id)
        val desired = if (patch) {
            ScimPayload.patch(resource(locked, type, binding), input,
                if (type == BridgeEntityType.USER) ScimPayload.userAttributes else ScimPayload.groupAttributes)
        } else input
        if ("externalId" in desired && desired["externalId"] != publicExternalId(binding)) {
            val key = externalKey(desired["externalId"])
            if (bindingSupport.findByExternalId(locked, type, key) != null) duplicate()
            bindings.changeExternalId(sourceId(locked), persisted(binding.id), key)
            binding.externalId = key
        }
        if (type == BridgeEntityType.USER) updateUser(locked, binding, desired) else updateGroup(locked, binding, desired)
        bindings.markSynced(persisted(binding.id), null, OffsetDateTime.now())
        resource(locked, type, binding)
    }

    fun delete(source: IdentitySourceEntity, type: BridgeEntityType, id: String) {
        write(source) { locked ->
            val binding = writableBinding(locked, type, id)
            if (type == BridgeEntityType.USER) {
                val member = user(locked, binding)
                val internalId = persisted(member.id)
                // Use the core lifecycle service so status changes revoke existing sessions.
                if (member.isActive()) membershipLifecycle.update(internalId, null, MembershipEntity.STATUS_DISABLED)
                membershipLifecycle.delete(internalId)
            } else {
                groupService.deleteByUuid(persisted(group(locked, binding).uuid))
            }
            bindings.deleteBinding(sourceId(locked), persisted(binding.id))
        }
    }

    private fun createUser(source: IdentitySourceEntity, input: Map<String, Any?>): Long {
        val tenantId = persisted(source.tenantId)
        val username = userName(input)
        if (memberships.usernameReserved(tenantId, username)) duplicate()
        val member = membershipProfiles.createWithProfile(
            tenantId = tenantId,
            spaceId = persisted(source.spaceId),
            username = username,
            email = ScimPayload.email(input["emails"]),
            displayName = ScimPayload.displayName(input),
        )
        val id = persisted(member.id)
        if (!active(input)) membershipLifecycle.update(id, null, MembershipEntity.STATUS_DISABLED)
        return id
    }

    private fun updateUser(source: IdentitySourceEntity, binding: IdentitySourceBindingEntity, input: Map<String, Any?>) {
        val member = user(source, binding)
        val id = persisted(member.id)
        val tenantId = persisted(member.tenantId)
        val username = userName(input)
        val email = ScimPayload.email(input["emails"])
        val display = ScimPayload.displayName(input)
        val status = when {
            "active" !in input -> member.status
            active(input) -> MembershipEntity.STATUS_ACTIVE
            else -> MembershipEntity.STATUS_DISABLED
        }
        val renamed = member.username != username
        if (renamed && memberships.usernameReserved(tenantId, username, exceptId = id)) duplicate()
        if (member.email != email && email != null && memberships.findMembershipByTenantAndEmail(tenantId, email)?.let { it.id != id } == true) duplicate()
        if (member.status != status) {
            membershipLifecycle.update(id, null, status)
            member.status = status
        }
        if (renamed && member.isActive()) tokenRevocation.revokeMembershipTokens(tenantId, id, member.username, member.uuid)
        if (renamed || member.email != email || member.displayName != display) {
            memberships.updateMembership(member.apply {
                this.username = username
                this.email = email
                this.displayName = display
                this.updatedAt = OffsetDateTime.now()
            })
        }
    }

    private fun createGroup(input: Map<String, Any?>): Long = persisted(groupService.create(
        CreateUserGroupReq(code = "scim-" + UUID.randomUUID(), name = groupName(input)),
    ).internalId)

    private fun updateGroup(source: IdentitySourceEntity, binding: IdentitySourceBindingEntity, input: Map<String, Any?>) {
        val group = group(source, binding)
        if (group.name != groupName(input)) groupService.updateByUuid(persisted(group.uuid), UpdateUserGroupReq(name = groupName(input)))
        replaceMembers(source, binding, ScimPayload.members(input["members"]))
    }

    private fun replaceMembers(source: IdentitySourceEntity, binding: IdentitySourceBindingEntity, memberIds: List<String>) {
        val groupUuid = persisted(group(source, binding).uuid)
        val requested = memberIds.map { persisted(user(source, findBinding(source, BridgeEntityType.USER, it)).uuid) }.toSet()
        val current = groupMembers(source, binding).map { (_, memberUuid) -> memberUuid }.toSet()
        val removed = current - requested
        val added = requested - current
        if (removed.isNotEmpty()) groupService.removeUsers(groupUuid, removed.toList())
        if (added.isNotEmpty()) groupService.addUsers(groupUuid, added.toList())
    }

    /** The source can only read and change memberships provisioned through that same source. */
    private fun groupMembers(source: IdentitySourceEntity, groupBinding: IdentitySourceBindingEntity): List<Pair<String, String>> {
        val groupUuid = persisted(group(source, groupBinding).uuid)
        val members = groupService.listMembersByUuid(groupUuid)
        val byInternalId = bindings.findByInternalIds(sourceId(source), BridgeEntityType.USER, members.mapNotNull { it.internalUserId })
        return members.mapNotNull { member ->
            val scimId = byInternalId[member.internalUserId]?.uuid ?: return@mapNotNull null
            member.userId?.let { scimId to it }
        }.sortedBy { it.first }
    }

    private fun resource(source: IdentitySourceEntity, type: BridgeEntityType, binding: IdentitySourceBindingEntity): Map<String, Any?> =
        buildMap {
            val id = persisted(binding.uuid)
            put("id", id)
            publicExternalId(binding)?.let { put("externalId", it) }
            if (type == BridgeEntityType.USER) {
                val member = user(source, binding)
                put("schemas", listOf(SCIM_USER))
                put("userName", member.username)
                put("active", member.isActive())
                member.displayName?.let { put("displayName", it) }
                member.email?.let { put("emails", listOf(mapOf("value" to it, "primary" to true))) }
                put("meta", mapOf("resourceType" to "User", "location" to location(source, "Users", id)))
            } else {
                put("schemas", listOf(SCIM_GROUP))
                put("displayName", group(source, binding).name)
                put("members", groupMembers(source, binding).map { (scimId, _) -> mapOf("value" to scimId) })
                put("meta", mapOf("resourceType" to "Group", "location" to location(source, "Groups", id)))
            }
        }

    private fun <T> write(source: IdentitySourceEntity, work: (IdentitySourceEntity) -> T): T =
        runner.inSyncTransaction(source) {
            val locked = sources.lockForProvisioning(sourceId(source), persisted(source.tenantId)) ?: missing()
            if (locked.status != 1 || locked.type != IdentitySourceRepository.SOURCE_TYPE_SCIM
                || locked.sovereigntyMode == SovereigntyMode.UIAM_MASTER
            ) throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "Source does not allow external writes")
            work(locked)
        }

    private fun writableBinding(source: IdentitySourceEntity, type: BridgeEntityType, id: String): IdentitySourceBindingEntity =
        findBinding(source, type, id).also {
            if (!it.managedBySource) throwError(ErrorCodeEnum.SOURCE_MANAGED_READONLY, "Resource is managed by UIAM")
        }

    private fun findBinding(source: IdentitySourceEntity, type: BridgeEntityType, id: String): IdentitySourceBindingEntity =
        bindings.findByUuids(sourceId(source), type, listOf(id)).firstOrNull { it.spaceId == source.spaceId } ?: missing()

    private fun user(source: IdentitySourceEntity, binding: IdentitySourceBindingEntity): MembershipEntity =
        binding.internalId?.let(memberships::findMembershipById)?.takeIf {
            it.tenantId == source.tenantId && it.spaceId == source.spaceId && it.deletedAt == null
        } ?: missing()

    private fun group(source: IdentitySourceEntity, binding: IdentitySourceBindingEntity) =
        binding.internalId?.let(groups::findGroupById)?.takeIf {
            it.tenantId == source.tenantId && it.spaceId == source.spaceId && it.deletedAt == null
        } ?: missing()

    private fun userName(input: Map<String, Any?>): String =
        ScimPayload.text((input["userName"] as? String)?.lowercase(Locale.ROOT), "userName", 50)
            ?: ScimPayload.invalid("invalidValue", "userName is required")

    private fun groupName(input: Map<String, Any?>): String =
        ScimPayload.text(input["displayName"], "displayName", 100) ?: ScimPayload.invalid("invalidValue", "displayName is required")

    private fun active(input: Map<String, Any?>): Boolean {
        if ("active" !in input) return true
        return input["active"] as? Boolean ?: ScimPayload.invalid("invalidValue", "active must be a boolean")
    }

    private fun sourceId(source: IdentitySourceEntity) = persisted(source.id)

    private fun publicExternalId(binding: IdentitySourceBindingEntity): String? =
        binding.externalId?.takeIf { it.startsWith(EXTERNAL_PREFIX) }?.removePrefix(EXTERNAL_PREFIX)

    private fun missing(): Nothing = throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "Resource not found")

    private fun duplicate(): Nothing = throwError(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS, "Resource already exists")

    companion object {
        private fun <T : Any> persisted(value: T?): T =
            value ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "The provisioning record is incomplete")

        const val BASE_PATH = "/v1/bridge/sources/{source_uuid}/scim/v2"
        private const val EXTERNAL_PREFIX = "external:"

        fun externalKey(value: Any?): String = ScimPayload.text(value, "externalId", 240)?.let { EXTERNAL_PREFIX + it }
            ?: "generated:" + UUID.randomUUID()

        private fun location(source: IdentitySourceEntity, collection: String, id: String) =
            BASE_PATH.replace("{source_uuid}", persisted(source.uuid)) + "/" + collection + "/" + id
    }
}
