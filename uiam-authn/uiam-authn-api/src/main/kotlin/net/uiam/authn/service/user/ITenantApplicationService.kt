package net.uiam.authn.service.user

import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationUpdateReq
import net.uiam.authn.domain.resp.ApplicationResp

/**
 * 应用服务接口
 *
 * 提供应用（OAuth2/OIDC 客户端）的 CRUD 和审核功能
 *
 * @author UIAM Team
 */
interface IApplicationService {

    /**
     * 创建应用
     *
     * @param tenantId 租户 ID
     * @param request 创建请求
     * @return 创建的应用
     */
    fun createApplication(tenantId: Long, request: ApplicationCreateReq): ApplicationResp

    /**
     * 更新应用
     *
     * @param id 应用 ID
     * @param request 更新请求
     * @return 更新后的应用
     */
    fun updateApplication(id: Long, request: ApplicationUpdateReq): ApplicationResp

    /**
     * 删除应用
     *
     * @param id 应用 ID
     */
    fun deleteApplication(id: Long)

    /**
     * 根据 ID 查询应用
     *
     * @param id 应用 ID
     * @return 应用响应对象
     */
    fun getApplicationById(id: Long): ApplicationResp?

    /**
     * 根据租户 ID 查询应用列表
     *
     * @param tenantId 租户 ID
     * @param pageNum 页码
     * @param pageSize 每页大小
     * @return 应用分页列表
     */
    fun listApplicationsByTenant(tenantId: Long, pageNum: Int, pageSize: Int): PageResult<ApplicationResp>

    /**
     * 提交应用审核
     *
     * @param id 应用 ID
     * @return 更新后的应用
     */
    fun submitForApproval(id: Long): ApplicationResp

    /**
     * 审核应用
     *
     * @param id 应用 ID
     * @param approved 是否通过审核
     * @param rejectReason 拒绝原因（如果未通过）
     * @return 更新后的应用
     */
    fun approveApplication(id: Long, approved: Boolean, rejectReason: String?): ApplicationResp

    /**
     * 查询待审核的应用列表
     *
     * @param tenantId 租户 ID
     * @param pageNum 页码
     * @param pageSize 每页大小
     * @return 待审核应用分页列表
     */
    fun listPendingApprovals(tenantId: Long?, pageNum: Int, pageSize: Int): PageResult<ApplicationResp>
}
