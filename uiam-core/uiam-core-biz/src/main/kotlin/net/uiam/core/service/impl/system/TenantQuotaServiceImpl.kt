package net.uiam.core.service.impl.system

import org.jooq.DSLContext
import org.springframework.stereotype.Service
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.TenantQuotaTypeEnum
import net.uiam.core.domain.resp.TenantQuotaUsageResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQuotaService
import net.uiam.core.service.user.ISpaceService
import net.uiam.db.tables.IdentityAgentIdentities

@Service
open class TenantQuotaServiceImpl(
    private val tenantRepository: TenantRepository,
    private val membershipRepository: MembershipRepository,
    private val spaceService: ISpaceService,
    private val dsl: DSLContext
) : ITenantQuotaService {

    override fun canCreateUser(tenantId: Long): Boolean {
        val tenant = tenantRepository.findTenantById(tenantId) ?: return false
        val userQuota = tenant.quotaUsers
        if (userQuota < 0) {
            return true
        }
        val currentUserCount = membershipRepository.countActiveMembershipsByTenant(tenantId)
        return currentUserCount < userQuota
    }

    override fun canCreateSpace(tenantId: Long): Boolean {
        val tenant = tenantRepository.findTenantById(tenantId) ?: return false
        val spaceQuota = tenant.quotaSpaces
        if (spaceQuota < 0) {
            return true
        }
        return spaceService.countByTenantId(tenantId) < spaceQuota
    }

    override fun canCreateAgent(tenantId: Long): Boolean {
        val tenant = tenantRepository.findTenantById(tenantId) ?: return false
        val agentQuota = tenant.quotaAgents
        if (agentQuota < 0) {
            return true
        }
        return countActiveAgents(tenantId) < agentQuota
    }

    /**
     * 活跃数字员工数：identity_agent_identities 中
     * deleted_at IS NULL 且 lifecycle_status <> 'RETIRED' 的行。
     *
     * identity_agent_identities 是 TENANT_SCOPED 表，租户谓词显式携带在 WHERE 中。
     * "RETIRED" 用字符串字面量 + 常量名注释：agent-api 不是本模块依赖
     * （见 uiam-core-biz/build.gradle.kts），无法引用 AgentIdentityEntity.LIFECYCLE_RETIRED。
     */
    protected open fun countActiveAgents(tenantId: Long): Int {
        val a = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
        return dsl.fetchCount(
            dsl.selectOne()
                .from(a)
                .where(
                    a.TENANT_ID.eq(tenantId),
                    a.DELETED_AT.isNull,
                    a.LIFECYCLE_STATUS.ne("RETIRED") // AgentIdentityEntity.LIFECYCLE_RETIRED
                )
        )
    }

    override fun getQuotaUsage(tenantId: Long): TenantQuotaUsageResp {
        val tenant = tenantRepository.findTenantById(tenantId)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $tenantId")

        val currentUserCount = membershipRepository.countActiveMembershipsByTenant(tenantId)
        val currentSpaceCount = spaceService.countByTenantId(tenantId)
        val userQuota = tenant.quotaUsers
        val spaceQuota = tenant.quotaSpaces

        val userRemaining = if (userQuota < 0) -1 else userQuota - currentUserCount
        val userUsagePercentage = if (userQuota < 0) 0f else (currentUserCount.toFloat() / userQuota * 100)
        val spaceRemaining = if (spaceQuota < 0) -1 else spaceQuota - currentSpaceCount
        val spaceUsagePercentage = if (spaceQuota < 0) 0f else (currentSpaceCount.toFloat() / spaceQuota * 100)

        return TenantQuotaUsageResp(
            tenantId = tenant.uuid ?: tenantId.toString(),
            tenantCode = tenant.code ?: "",
            tenantName = tenant.name ?: "",
            userQuota = userQuota,
            userCount = currentUserCount,
            userRemaining = userRemaining,
            userUsagePercentage = userUsagePercentage,
            spaceQuota = spaceQuota,
            spaceCount = currentSpaceCount,
            spaceRemaining = spaceRemaining,
            spaceUsagePercentage = spaceUsagePercentage
        )
    }

    override fun updateQuota(tenantId: Long, userQuota: Int, spaceQuota: Int) {
        val tenant = tenantRepository.findTenantById(tenantId)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $tenantId")

        tenant.quotaUsers = userQuota
        tenant.quotaSpaces = spaceQuota
        tenant.updatedAt = java.time.OffsetDateTime.now()
        tenantRepository.updateTenant(tenant)
    }

    override fun checkQuotaOrThrow(tenantId: Long, quotaType: TenantQuotaTypeEnum) {
        when (quotaType) {
            TenantQuotaTypeEnum.USER -> if (!canCreateUser(tenantId)) {
                throwError(ErrorCodeEnum.QUOTA_EXCEEDED, "租户用户配额已满，无法创建新用户")
            }
            TenantQuotaTypeEnum.SPACE -> if (!canCreateSpace(tenantId)) {
                throwError(ErrorCodeEnum.QUOTA_EXCEEDED, "租户空间配额已满，无法创建新空间")
            }
            TenantQuotaTypeEnum.AGENT -> if (!canCreateAgent(tenantId)) {
                throwError(ErrorCodeEnum.QUOTA_EXCEEDED, "租户数字员工配额已满，无法创建新数字员工")
            }
        }
    }
}
