package net.uiam.core.service.impl.space

import org.slf4j.LoggerFactory
import org.springframework.context.annotation.Lazy
import org.springframework.stereotype.Service
import net.uiam.authn.service.IApplicationService
import net.uiam.core.domain.resp.QuotaUsageResp
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantConfigRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.space.ISpaceQuotaService

@Service
class SpaceQuotaServiceImpl(
    private val spaceRepository: SpaceRepository,
    private val membershipRepository: MembershipRepository,
    private val tenantConfigRepository: TenantConfigRepository,
    private val tenantRepository: TenantRepository,
    @Lazy private val applicationService: IApplicationService
) : ISpaceQuotaService {

    private val logger = LoggerFactory.getLogger(SpaceQuotaServiceImpl::class.java)

    companion object {
        const val DEFAULT_MAX_USERS = 100
        const val DEFAULT_MAX_SPACES = 10
        const val UNLIMITED = -1
        const val KEY_MAX_USERS = "quota.max_users"
        const val KEY_MAX_SPACES = "quota.max_spaces"

        // integration-scenarios 029：应用数配额
        const val DEFAULT_MAX_APPLICATIONS = 10
        const val KEY_MAX_APPLICATIONS = "quota.max_applications"
    }

    override fun canCreateSpace(tenantId: Long): Boolean {
        val maxSpaces = getMaxSpaces(tenantId)
        if (maxSpaces == UNLIMITED) return true
        return spaceRepository.countSpacesByTenant(tenantId) < maxSpaces
    }

    override fun canCreateUser(tenantId: Long, spaceId: Long?): Boolean {
        val maxUsers = getMaxUsers(tenantId)
        if (maxUsers == UNLIMITED) return true
        return membershipRepository.countActiveMembershipsByTenant(tenantId) < maxUsers
    }

    override fun canCreateApplication(tenantId: Long): Boolean {
        val maxApplications = getMaxApplications(tenantId)
        if (maxApplications == UNLIMITED) return true
        return applicationService.countActiveApplicationsByTenant(tenantId) < maxApplications
    }

    override fun getMaxApplications(tenantId: Long): Int {
        return getQuotaConfig(tenantId, KEY_MAX_APPLICATIONS)?.toIntOrNull() ?: DEFAULT_MAX_APPLICATIONS
    }

    override fun getQuotaUsage(tenantId: Long): QuotaUsageResp {
        val spaceCount = spaceRepository.countSpacesByTenant(tenantId)
        val userCount = membershipRepository.countActiveMembershipsByTenant(tenantId)
        val maxSpaces = getMaxSpaces(tenantId)
        val maxUsers = getMaxUsers(tenantId)
        // 029：应用维度（软删不计）
        val applicationCount = applicationService.countActiveApplicationsByTenant(tenantId)
        val maxApplications = getMaxApplications(tenantId)

        return QuotaUsageResp(
            tenantId = tenantRepository.findTenantById(tenantId)?.uuid ?: "",
            spaceCount = spaceCount,
            maxSpaces = maxSpaces,
            userCount = userCount,
            maxUsers = maxUsers,
            canCreateSpace = maxSpaces == UNLIMITED || spaceCount < maxSpaces,
            canCreateUser = maxUsers == UNLIMITED || userCount < maxUsers,
            applicationCount = applicationCount,
            maxApplications = maxApplications,
            canCreateApplication = maxApplications == UNLIMITED || applicationCount < maxApplications
        )
    }

    override fun getMaxSpaces(tenantId: Long): Int {
        return getQuotaConfig(tenantId, KEY_MAX_SPACES)?.toIntOrNull() ?: DEFAULT_MAX_SPACES
    }

    override fun getMaxUsers(tenantId: Long): Int {
        return getQuotaConfig(tenantId, KEY_MAX_USERS)?.toIntOrNull() ?: DEFAULT_MAX_USERS
    }

    private fun getQuotaConfig(tenantId: Long, configKey: String): String? {
        return try {
            tenantConfigRepository.findTenantConfig(tenantId, configKey)?.configValue
        } catch (e: Exception) {
            logger.warn("Failed to read quota config '{}' for tenant {}: {}", configKey, tenantId, e.message)
            null
        }
    }
}
