package net.uiam.authz.service

import net.uiam.authz.domain.req.CreateAclEntryReq
import net.uiam.authz.domain.req.UpdateAclEntryReq
import net.uiam.authz.domain.resp.AclEntryResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * ACL 资源授权条目管理服务（多模型权限系统）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
interface IAclEntryService {

    /**
     * 创建条目（主体 uuid 服务端解析；作用域取请求上下文）
     */
    fun create(req: CreateAclEntryReq): AclEntryResp

    /**
     * 更新条目（动作/效果/过期）
     */
    fun update(uuid: String, req: UpdateAclEntryReq): AclEntryResp

    /**
     * 软删条目
     */
    fun delete(uuid: String)

    /**
     * 按 uuid 查条目
     */
    fun getByUuid(uuid: String): AclEntryResp?

    /**
     * 管理面分页（统一查询标准：q/filter/sort/page/size）
     *
     * @param spaceUuid 作用域筛选（uuid；null=全部作用域）
     */
    fun list(
        spaceUuid: String?,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<AclEntryResp>
}
