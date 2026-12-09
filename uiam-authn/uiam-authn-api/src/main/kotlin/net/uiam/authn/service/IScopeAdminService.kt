package net.uiam.authn.service

import net.uiam.authn.domain.req.ScopeCreateReq
import net.uiam.authn.domain.req.ScopeUpdateReq
import net.uiam.authn.domain.resp.ScopeResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * Scope 目录管理服务（integration-scenarios 038/054）
 *
 * 平台预置 scope（tenant 0）各租户可见只读；租户自建 scope 可全生命周期管理。
 *
 * @author UIAM Team
 */
interface IScopeAdminService {

    /** 注册 scope（当前租户命名空间；code 与平台预置/本租户已有值冲突 → 400） */
    fun create(tenantId: Long, request: ScopeCreateReq): ScopeResp

    /** 更新名称/描述（uuid 定位；平台预置只读） */
    fun update(tenantId: Long, uuid: String, request: ScopeUpdateReq): ScopeResp

    /** 停用（停用后新应用引用被拒；平台预置只读） */
    fun deactivate(tenantId: Long, uuid: String): ScopeResp

    /** 启用 */
    fun activate(tenantId: Long, uuid: String): ScopeResp

    /** 详情 */
    fun get(tenantId: Long, uuid: String): ScopeResp?

    /** 分页列表（q 命中 code/name；filter 为 AND-only RSQL；含平台预置） */
    fun page(
        tenantId: Long,
        q: String?,
        filter: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<ScopeResp>
}
