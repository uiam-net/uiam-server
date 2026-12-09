package net.uiam.core.service.application

import net.uiam.core.domain.req.AppGroupCreateReq
import net.uiam.core.domain.req.AppGroupUpdateReq
import net.uiam.core.domain.resp.AppGroupResp

interface IAppGroupService {
    fun getByUuid(uuid: String): AppGroupResp?
    fun create(tenantId: Long, req: AppGroupCreateReq): AppGroupResp
    fun update(uuid: String, req: AppGroupUpdateReq): AppGroupResp
    fun delete(uuid: String)
}
