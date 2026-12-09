package net.uiam.server.service

import net.uiam.server.controller.TenantDiscoveryController.TenantLink
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantService
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Service

/**
 * 租户发现服务
 *
 * 通过邮箱或手机号查找用户关联的租户列表，返回对应的子域名链接。
 *
 * @author UIAM Team
 */
@Service
class TenantDiscoveryService(
    private val membershipRepository: MembershipRepository,
    private val tenantService: ITenantService,
    @Value("\${uiam.tenant.resolver.base-domain:uiam.net}")
    private val baseDomain: String,
    @Value("\${uiam.tenant.resolver.console-suffix:.console}")
    private val consoleSuffix: String = ".console"
) {
    private val logger = LoggerFactory.getLogger(TenantDiscoveryService::class.java)

    /**
     * 通过标识符查找关联的租户
     *
     * 搜索所有租户中 email 或 phone 匹配的 membership 记录，
     * 返回对应的租户子域名链接。
     *
     * @param identifier 邮箱或手机号
     * @return 关联的租户子域名链接列表
     */
    fun discoverTenants(identifier: String): List<TenantLink> {
        // 先按邮箱查找，再按手机号查找，合并结果
        val byEmail = membershipRepository.listMembershipsByEmail(identifier)
        val byPhone = membershipRepository.listMembershipsByPhone(identifier)
        val memberships: List<MembershipEntity> = (byEmail + byPhone).distinctBy { it.id }

        logger.debug("租户发现：标识符={}, 匹配到 {} 条 membership 记录", identifier, memberships.size)

        return memberships.mapNotNull { membership ->
            val tenantId = membership.tenantId ?: return@mapNotNull null
            val tenant = tenantService.getTenantById(tenantId) ?: return@mapNotNull null
            val tenantCode = tenant.code ?: return@mapNotNull null

            TenantLink(
                tenantName = tenant.name ?: tenantCode,
                consoleUrl = "https://${tenantCode}${consoleSuffix}.${baseDomain}",
                authUrl = "https://${tenantCode}.${baseDomain}"
            )
        }
    }
}
