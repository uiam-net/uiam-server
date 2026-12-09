package net.uiam.agent.service

import net.uiam.agent.domain.req.RegisterAgentIdentityReq
import net.uiam.agent.domain.req.UpdateAgentIdentityReq
import net.uiam.agent.domain.resp.AgentIdentityResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 智能体身份码（AIC）登记服务接口
 *
 * 提供 AIC 的手工登记（M1）、查询、元数据更新与生命周期操作
 * （锁定 / 解锁 / 注销，对齐 GB/Z 185.3 账户语义）。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
interface IAgentIdentityService {

    /**
     * 登记智能体身份码（M1 手工模式）。
     *
     * 同租户内已软删除的同 AIC 登记行走"复活"语义（更新原行），
     * 保证 `aic` 全局唯一约束不被破坏。
     */
    fun register(request: RegisterAgentIdentityReq): AgentIdentityResp

    /** 按 UUID 查询 */
    fun getByUuid(uuid: String): AgentIdentityResp?

    /** 按 AIC（精确匹配，输入自动规范化）查询 */
    fun getByAic(aic: String): AgentIdentityResp?

    /**
     * 分页查询当前租户的 AIC 登记（统一查询标准：
     * q / filter(RSQL) / sort / page / size）
     */
    fun pageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AgentIdentityResp>

    /** 更新登记元数据（签发方 / 本体 AIC / CAI 引用；绑定关系不可变） */
    fun update(uuid: String, request: UpdateAgentIdentityReq): AgentIdentityResp?

    /** 锁定（GB/Z 185.3 账户锁定 → SUSPENDED） */
    fun suspend(uuid: String): AgentIdentityResp?

    /** 解锁（→ REGISTERED，仅 SUSPENDED 可解锁） */
    fun resume(uuid: String): AgentIdentityResp?

    /** 注销（→ REVOKED，终态） */
    fun revoke(uuid: String): AgentIdentityResp?

    /** 软删除登记行（同 AIC 可再次登记，走复活语义） */
    fun delete(uuid: String): Boolean
}
