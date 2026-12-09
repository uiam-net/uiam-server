package net.uiam.authz.service

import net.uiam.authz.domain.req.CreateAbacPolicyReq
import net.uiam.authz.domain.req.UpdateAbacPolicyReq
import net.uiam.authz.domain.resp.AbacPolicyResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * ABAC 属性策略管理服务（多模型权限系统）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
interface IAbacPolicyService {

    /**
     * 创建策略（作用域取请求上下文：有空间=空间策略，无空间=租户全局）
     */
    fun create(req: CreateAbacPolicyReq): AbacPolicyResp

    /**
     * 全量更新策略
     */
    fun update(uuid: String, req: UpdateAbacPolicyReq): AbacPolicyResp

    /**
     * 软删策略
     */
    fun delete(uuid: String)

    /**
     * 按 uuid 查策略
     */
    fun getByUuid(uuid: String): AbacPolicyResp?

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
    ): PageResult<AbacPolicyResp>

    /**
     * 条件表达式校验（不落库）；返回错误列表，空=合法
     */
    fun validateCondition(condition: String): List<String>
}
