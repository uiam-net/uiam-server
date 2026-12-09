package net.uiam.core.service.impl.system

import org.springframework.stereotype.Service
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQueryService
import net.uiam.core.domain.entity.toResp

@Service
class TenantQueryServiceImpl(
    private val tenantRepository: TenantRepository
) : ITenantQueryService {

    override fun getById(id: Long): TenantResp? {
        return tenantRepository.findTenantById(id)?.toResp()
    }

    override fun getByUuid(uuid: String): TenantResp? {
        return tenantRepository.findTenantByUuid(uuid)?.toResp()
    }
}
