package net.uiam.audit.service

import org.springframework.stereotype.Component
import net.uiam.authn.service.IApplicationService
import net.uiam.authz.service.IRoleService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import net.uiam.dept.service.IOrganizationService

@Component
class AuditIdentifierResolver(
    private val membershipBaseService: IMembershipBaseService,
    private val tenantBaseService: ITenantBaseService,
    private val spaceService: ISpaceService,
    private val applicationService: IApplicationService,
    private val roleService: IRoleService,
    private val organizationService: IOrganizationService
) {

    fun resolveTenantUuidByCode(tenantCode: String?): String? {
        if (tenantCode.isNullOrBlank()) {
            return null
        }
        return tenantBaseService.getByCode(tenantCode)?.id
            ?: tenantCode.takeIf(::looksLikeUuid)
    }

    fun resolveUserInternalId(identifier: String?): Long? {
        if (identifier.isNullOrBlank()) {
            return null
        }
        return membershipBaseService.getByUuid(identifier)?.internalId
            ?: identifier.toLongOrNull()
    }

    fun resolveUserUuid(internalId: Long?): String? {
        return internalId?.let { membershipBaseService.getById(it)?.id }
    }

    fun resolveTargetInternalId(targetType: String?, identifier: String?): Long? {
        if (identifier.isNullOrBlank()) {
            return null
        }

        val numericId = identifier.toLongOrNull()
        return when (normalizeTargetType(targetType)) {
            "user" -> resolveUserInternalId(identifier)
            "tenant", "tenantsettings" -> tenantBaseService.getByUuid(identifier)?.internalId ?: numericId
            "space", "spacesecuritysettings" -> spaceService.getByUuid(identifier)?.internalId ?: numericId
            "application" -> applicationService.getById(identifier)?.internalId ?: numericId
            "role" -> roleService.getByUuid(identifier)?.internalId ?: numericId
            "organization" -> organizationService.getByUuid(identifier)?.internalId ?: numericId
            else -> numericId
        }
    }

    fun resolveTargetUuid(targetType: String?, internalId: Long?): String? {
        if (internalId == null) {
            return null
        }

        return when (normalizeTargetType(targetType)) {
            "user" -> membershipBaseService.getById(internalId)?.id
            "tenant", "tenantsettings" -> tenantBaseService.getById(internalId)?.id
            "space", "spacesecuritysettings" -> spaceService.getById(internalId)?.id
            "application" -> applicationService.getById(internalId.toString())?.id
            "role" -> roleService.getById(internalId)?.id
            "organization" -> organizationService.getById(internalId)?.id
            else -> null
        }
    }

    private fun normalizeTargetType(targetType: String?): String {
        return targetType
            ?.trim()
            ?.lowercase()
            .orEmpty()
    }

    private fun looksLikeUuid(value: String): Boolean {
        return UUID_REGEX.matches(value)
    }

    companion object {
        private val UUID_REGEX =
            Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$")
    }
}
