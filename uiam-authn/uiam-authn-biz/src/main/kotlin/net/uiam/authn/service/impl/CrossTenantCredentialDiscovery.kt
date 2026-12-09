package net.uiam.authn.service.impl

import org.springframework.stereotype.Component
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService

/**
 * 跨租户候选发现 + 批量验密（从 IdentityLoginServiceImpl.loginAcrossTenants 抽取，逻辑零改动）。
 *
 * 供 IdentityLoginServiceImpl 与登录引擎 IDENTIFICATION stage 复用：
 * 1. 按 username/email/phone 跨租户查 membership，合并去重后仅保留 active；
 * 2. 关联租户并过滤禁用/过期租户，按租户去重得到候选；
 * 3. verifyPasswordAcrossMemberships 一次批量验密，只保留凭据命中的候选对。
 *
 * 不含锁定检查与失败计数——那两步是编排职责，留在调用方。
 */
@Component
open class CrossTenantCredentialDiscovery(
    private val membershipRepository: MembershipRepository,
    private val tenantService: ITenantBaseService,
    private val credentialService: ICredentialBaseService,
    private val loginAttemptTracker: RedisLoginAttemptTracker,
) {

    /**
     * @param verified 凭据命中的候选（tenant, membership）
     * @param foundAnyMembership identifier 在任意租户是否存在 active membership
     */
    data class DiscoveryResult(
        val verified: List<Pair<TenantResp, MembershipEntity>>,
        val foundAnyMembership: Boolean,
    )

    open fun discover(identifier: String, password: String): DiscoveryResult =
        discover(identifier, password, null)

    open fun discover(identifier: String, password: String, tenantIdFilter: Long?): DiscoveryResult {
        val memberships = (
            membershipRepository.listMembershipsByUsername(identifier) +
                membershipRepository.listMembershipsByEmail(identifier) +
                membershipRepository.listMembershipsByPhone(identifier)
            ).distinctBy { it.id }
            .filter { it.isActive() }
            .filter { tenantIdFilter == null || it.tenantId == tenantIdFilter }

        if (memberships.isEmpty()) {
            return DiscoveryResult(verified = emptyList(), foundAnyMembership = false)
        }

        // 批量验密：一次查询取全部候选凭证后按序比对（此前逐租户 N 次 SELECT + N 次 bcrypt）；
        // 命中全部返回——多租户用户密码命中多个租户时保持选择态语义
        val candidatePairs = memberships.mapNotNull { membership ->
            val tenantId = membership.tenantId ?: return@mapNotNull null
            val tenant = tenantService.getById(tenantId) ?: return@mapNotNull null
            if (tenant.status != 1) return@mapNotNull null
            val expireTime = tenant.expireTime
            if (expireTime != null && expireTime.isBefore(java.time.LocalDateTime.now())) return@mapNotNull null
            tenant to membership
        }.distinctBy { it.first.id }

        val matchedMembershipIds = credentialService.verifyPasswordAcrossMemberships(
            candidatePairs.mapNotNull { it.second.id },
            password
        )
        val verified = candidatePairs.filter { it.second.id in matchedMembershipIds }

        return DiscoveryResult(verified = verified, foundAnyMembership = true)
    }
}
