package net.uiam.core.service.identity

import net.uiam.core.domain.req.IdentitySourceCreateReq
import net.uiam.core.domain.req.IdentitySourceUpdateReq
import net.uiam.core.domain.resp.IdentitySourceResp

/**
 * 身份源服务接口
 *
 * @author UIAM Team
 */
interface IIdentitySourceService {

    fun getByUuid(uuid: String): IdentitySourceResp?

    fun create(tenantId: Long, req: IdentitySourceCreateReq): IdentitySourceResp

    fun update(uuid: String, req: IdentitySourceUpdateReq): IdentitySourceResp

    fun delete(uuid: String)
}
