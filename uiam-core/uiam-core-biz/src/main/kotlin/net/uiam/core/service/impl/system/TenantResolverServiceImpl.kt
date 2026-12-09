package net.uiam.core.service.impl.system

import org.springframework.cache.annotation.Cacheable
import org.springframework.stereotype.Service
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.repository.TenantDomainRepository
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.system.ITenantResolverService
import java.time.LocalDateTime

@Service
open class TenantResolverServiceImpl(
    private val tenantService: ITenantBaseService,
    private val tenantDomainRepository: TenantDomainRepository
) : ITenantResolverService {

    @Cacheable(value = ["tenant"], key = "'tenant:domain:' + #domain", unless = "#result == null")
    override fun getTenantByDomain(domain: String): TenantResp? {
        val tenantDomain = tenantDomainRepository.findTenantDomain(domain) ?: return null
        val tenantId = tenantDomain.tenantId ?: return null
        return tenantService.getById(tenantId)
    }

    @Cacheable(value = ["tenant"], key = "'tenant:code:' + #code", unless = "#result == null")
    override fun getTenantByCode(code: String): TenantResp? {
        return tenantService.getByCode(code)
    }

    override fun getTenantByUuid(uuid: String): TenantResp? {
        return tenantService.getByUuid(uuid)
    }

    override fun getTenantById(id: Long): TenantResp? {
        return tenantService.getById(id)
    }

    override fun validateTenant(tenantId: Long): Boolean {
        val tenant = tenantService.getById(tenantId) ?: return false
        if (tenant.status != 1) {
            return false
        }
        val expireTime = tenant.expireTime
        return expireTime == null || !expireTime.isBefore(LocalDateTime.now())
    }
}
