package net.uiam.authz.service

import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.authz.domain.req.PermissionCreateReq
import net.uiam.authz.domain.req.PermissionDescriptionApplyReq
import net.uiam.authz.domain.req.PermissionUpdateReq
import net.uiam.authz.domain.resp.PermissionBatchImportResp
import net.uiam.authz.domain.resp.PermissionDescriptionApplyResp
import net.uiam.authz.domain.resp.PermissionResp

/**
 * 租户权限服务接口
 *
 * 提供租户管理员管理本租户权限的功能
 * 权限只对当前租户生效
 *
 * @author UIAM Team
 * @since 2026-03-09
 */
interface ITenantPermissionService {

    /**
     * 分页查询当前租户的权限列表
     *
     * @param current 当前页
     * @param size 每页大小
     * @param keyword 关键词（权限代码或名称）
     * @param type 权限类型
     * @param status 状态
     * @return 权限分页结果
     */
    fun getTenantPermissions(
        current: Int,
        size: Int,
        keyword: String?,
        type: String?,
        status: Int?
    ): PageResult<PermissionResp>

    /**
     * 空间权限列表（统一查询标准入口，/admv1/spaces/permissions）
     *
     * filter 为 AND-only RSQL（PermissionRsqlFilterAdapter 白名单编译），q 为关键词
     * contains，sort 为 `a,-b` 白名单排序；tenant + space + 软删基线在仓储层强制追加。
     * 默认排序保留现状 sort_order asc, created_at desc。
     */
    fun pageByFilter(
        tenantId: Long,
        spaceId: Long,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<PermissionResp>

    /**
     * 根据ID获取权限详情
     *
     * @param permissionId 权限ID
     * @return 权限详情
     */
    fun getTenantPermission(permissionId: String): PermissionResp

    /**
     * 创建租户权限
     *
     * @param request 创建请求
     * @return 创建的权限
     */
    fun createTenantPermission(request: PermissionCreateReq): PermissionResp

    /**
     * 批量导入权限（迁移期专用）
     *
     * 幂等键 = code（同空间内已存在则跳过，返回 EXISTED）；
     * 单条失败不影响其余条目，逐条返回结果。
     *
     * @param requests 创建请求列表
     * @return 逐条导入结果汇总
     */
    fun batchImportPermissions(requests: List<PermissionCreateReq>): PermissionBatchImportResp

    /**
     * 更新租户权限
     *
     * @param permissionId 权限ID
     * @param request 更新请求
     * @return 更新后的权限
     */
    fun updateTenantPermission(
        permissionId: String,
        request: PermissionUpdateReq
    ): PermissionResp

    /**
     * 删除租户权限
     *
     * @param permissionId 权限ID
     */
    fun deleteTenantPermission(permissionId: String)

    /**
     * 启用权限
     *
     * @param permissionId 权限ID
     */
    fun activateTenantPermission(permissionId: String)

    /**
     * 禁用权限
     *
     * @param permissionId 权限ID
     */
    fun deactivateTenantPermission(permissionId: String)

    /**
     * 批量应用 AI 生成的权限描述建议
     *
     * 唯一写库入口：逐条走 updateTenantPermission（tenant+space 作用域校验、
     * 系统权限拒绝天然生效），单条失败不影响其余条目，逐条 UPDATED/FAILED。
     */
    fun applyDescriptionSuggestions(request: PermissionDescriptionApplyReq): PermissionDescriptionApplyResp
}
