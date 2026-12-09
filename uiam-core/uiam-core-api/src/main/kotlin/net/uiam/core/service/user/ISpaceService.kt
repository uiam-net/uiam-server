package net.uiam.core.service.user

import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.domain.query.SpaceQuery
import net.uiam.core.domain.req.SpaceCreateReq
import net.uiam.core.domain.req.SpaceUpdateReq
import net.uiam.core.domain.resp.SpaceResp

/**
 * 空间服务接口
 *
 * @author UIAM Team
 * @since 2026-02-26
 */
interface ISpaceService {

    /**
     * 获取用户可访问的空间列表
     *
     * @param tenantCode 租户代码
     * @param userId 用户 ID
     * @return 空间列表
     */
    fun getSpacesByUser(tenantId: Long, userId: Long): List<SpaceResp>

    /**
     * 根据租户 ID 和代码获取空间
     *
     * @param tenantId 租户 ID
     * @param code 空间代码
     * @return 空间响应对象，不存在返回 null
     */
    fun getByCode(tenantId: Long, code: String): SpaceResp?

    /**
     * 创建空间
     *
     * @param request 创建请求
     * @return 创建的空间
     */
    fun createSpace(request: SpaceCreateReq): SpaceResp

    /**
     * 更新空间
     *
     * @param id 空间 ID
     * @param request 更新请求
     * @return 更新后的空间
     */
    fun updateSpace(id: Long, request: SpaceUpdateReq): SpaceResp

    /**
     * 删除空间
     *
     * @param id 空间 ID
     */
    fun deleteSpace(id: Long)

    /**
     * 验证空间存在
     *
     * @param id 空间 ID
     * @throws NoSuchElementException 如果空间不存在
     */
    fun validateExists(id: Long)

    /**
     * 根据 UUID 获取空间
     *
     * @param uuid 空间 UUID
     * @return 空间响应对象，不存在返回 null
     */
    fun getByUuid(uuid: String): SpaceResp?

    /**
     * 根据 ID 获取空间
     *
     * @param id 空间 ID
     * @return 空间响应对象，不存在返回 null
     */
    fun getById(id: Long): SpaceResp?

    /**
     * 更新空间状态
     *
     * @param id 空间 ID
     * @param isSuspended 是否暂停
     */
    fun updateStatus(id: Long, isSuspended: Boolean)

    /**
     * 获取空间统计
     *
     * @param tenantId 租户 ID
     * @return 统计数据
     */
    fun getStatistics(tenantId: Long): Map<String, Any>

    /**
     * 统计租户下的空间数量
     *
     * @param tenantId 租户ID
     * @return 空间数量
     */
    fun countByTenantId(tenantId: Long): Int

    // ========== 批量操作 ==========

    /**
     * 批量创建空间
     */
    fun batchCreateSpaces(requests: List<SpaceCreateReq>): List<SpaceResp>

    /**
     * 批量删除空间
     */
    fun batchDeleteSpaces(ids: List<Long>)

    // ========== 软删除/恢复 ==========

    /**
     * 软删除空间（设置 deletedAt）
     */
    fun softDeleteSpace(id: Long)

    /**
     * 恢复已软删除的空间
     */
    fun restoreSpace(id: Long)

    // ========== 状态管理（集成状态机）==========

    /**
     * 状态转换（通过状态机校验）
     */
    fun transitionSpace(id: Long, targetStatus: String): SpaceResp

    /**
     * 检查是否可以转换到目标状态
     */
    fun canTransition(id: Long, targetStatus: String): Boolean

    /**
     * 获取空间状态
     */
    fun getSpaceStatus(id: Long): String

    // ========== 高级查询 ==========

    /**
     * 高级搜索空间
     */
    fun searchSpaces(tenantId: Long, query: SpaceQuery): PageResult<SpaceResp>

    /**
     * 按类型查询空间
     */
    fun listByType(tenantId: Long, type: String): List<SpaceResp>

    /**
     * 按状态查询空间
     */
    fun listByStatus(tenantId: Long, status: String): List<SpaceResp>
}
