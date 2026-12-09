package net.uiam.agent.service

import net.uiam.agent.domain.req.AgentInstantiateReq
import net.uiam.agent.domain.req.AgentUpdateReq
import net.uiam.agent.domain.resp.AgentCredentialResp
import net.uiam.agent.domain.resp.AgentInstantiateResp
import net.uiam.agent.domain.resp.AgentResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * Agent 主体服务接口
 *
 * 提供 Agent 实例化（P6 主体模型四件套）与生命周期状态机（Task 8）：
 *
 * - 实例化：单个事务内完成模板读取 → 配额校验 → owner 解析 → M2M OAuth
 *   应用创建（自动建 SA membership）→ 模板角色指派 → Agent 治理登记行落库
 *   → 生命周期事件发布；
 * - 生命周期：suspend / activate / retire / transferOwner / rotateCredentials
 *   与 AIC→lifecycle 强制同步（[syncFromAic]）。全部先按 uuid 解析登记行
 *   （缺失 → `AGENT_NOT_FOUND` 30030），再校验状态矩阵（非法 →
 *   `AGENT_LIFECYCLE_INVALID` 30033），最后执行撤销联动（吊销 token /
 *   停用底层应用 / 停用 SA membership）并发布 `agent.*` 生命周期事件。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
interface IAgentService {

    /**
     * 从模板实例化一个 Agent。
     *
     * - 模板不存在/停用 → `AGENT_TEMPLATE_NOT_FOUND`（30031）；
     * - 租户数字员工配额已满 → `QUOTA_EXCEEDED`（40022）；
     * - owner 团队/用户无法解析 → `AGENT_OWNER_REQUIRED`（30035）；
     * - AIC（可选）结构非法 → `VALIDATION_ERROR`（40002）；
     * - 外部映射（externalAgentSystem + externalAgentId）已绑定 →
     *   `AGENT_EXTERNAL_MAPPING_CONFLICT`（30038）。
     *
     * 返回的一次性 `clientSecret` 仅存在于响应对象中（绝不落日志/审计/事件）。
     */
    fun instantiate(req: AgentInstantiateReq): AgentInstantiateResp

    /**
     * 按 UUID 查询 Agent 登记行（uuid → 实体 → [AgentResp] 组装，关联对象
     * 一律 uuid）；不存在返回 null（由调用方决定 404 语义）。
     */
    fun getByUuid(uuid: String): AgentResp?

    /**
     * 分页查询当前租户的 Agent 登记行（统一查询标准：q / filter(RSQL) /
     * sort / page / size）。filter 白名单见
     * [net.uiam.agent.search.AgentRsqlFilterAdapter]（owner.* 过滤延后 P8，
     * 裁决 R4）。
     */
    fun pageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AgentResp>

    /**
     * 更新 Agent 治理元数据（仅 display_name/description/agent_code）。
     *
     * - 登记行不存在 → `AGENT_NOT_FOUND`（30030）；
     * - agent_code 租户内撞码 → `AGENT_CODE_DUPLICATED`（30039）。
     */
    fun update(uuid: String, request: AgentUpdateReq): AgentResp

    /**
     * 停用 Agent：`ACTIVE|ORPHANED → SUSPENDED`。
     *
     * 撤销联动 = [IApplicationAdminService.suspendApplication]（先吊销全部
     * token 再停用底层应用，断流+停用一体）。
     *
     * - 登记行不存在 → `AGENT_NOT_FOUND`（30030）；
     * - 非 ACTIVE/ORPHANED 状态 → `AGENT_LIFECYCLE_INVALID`（30033）；
     * - 底层应用缺失/停用失败 → `AGENT_NOT_FOUND` / `BUSINESS_ERROR`（40001）。
     *
     * 成功发布 `agent.suspended` 事件。返回流转后的 [AgentResp]。
     */
    fun suspend(uuid: String): AgentResp

    /** 标记数字员工已完成周期复审（写入 `last_reviewed_at`，ADR-1）。 */
    fun markReviewed(uuid: String): AgentResp = getByUuid(uuid)!!

    /**
     * 激活 Agent：`SUSPENDED → ACTIVE`。
     *
     * 撤销联动 = [IApplicationAdminService.activateApplication]（恢复底层应用）。
     * ORPHANED 状态不可直接激活（须先 [transferOwner] 归属后自动复活）。
     *
     * - 非 SUSPENDED 状态 → `AGENT_LIFECYCLE_INVALID`（30033）。
     *
     * 成功发布 `agent.activated` 事件。返回流转后的 [AgentResp]。
     */
    fun activate(uuid: String): AgentResp

    /**
     * 退役 Agent：任意非 RETIRED 状态 → `RETIRED`（终态，不可逆）。
     *
     * 撤销联动 = [IApplicationAdminService.suspendApplication]（应用永久停用+断流）
     * + 停用 SA membership（membership status → 0，缓存逐出 + 存量 token 吊销）。
     *
     * - 已 RETIRED → `AGENT_LIFECYCLE_INVALID`（30033）。
     *
     * 成功发布 `agent.retired` 事件。返回流转后的 [AgentResp]。
     */
    fun retire(uuid: String): AgentResp

    /**
     * 转移 owner（责任团队/管理人）：任意状态可用（ORPHANED 的唯一出口）。
     *
     * 写入 `owner_team_id/owner_user_id`；若当前为 ORPHANED 则复活为 ACTIVE
     * 并激活底层应用（[IApplicationAdminService.activateApplication]）。
     *
     * - 新 owner 团队/用户无法解析 → `AGENT_OWNER_REQUIRED`（30035）。
     *
     * 成功发布 `agent.owner-transferred` 事件（携带新 owner uuid）。
     * 返回转移后的 [AgentResp]。
     */
    fun transferOwner(uuid: String, newTeamUuid: String, newUserUuid: String): AgentResp

    /**
     * 轮换 Agent 凭据：优先走双密钥重叠轮换窗口（[IApplicationSecretService.rotateSecret]），
     * 宽限期内新旧密钥并存不中断在途请求。
     *
     * - 登记行或底层应用不存在 → `AGENT_NOT_FOUND`（30030）。
     *
     * 返回的一次性 `clientSecret` 仅存在于响应对象中（绝不落日志/审计/事件）。
     * 成功发布 `agent.credentials-rotated` 事件。
     */
    fun rotateCredentials(uuid: String, gracePeriodHours: Long? = null): AgentCredentialResp

    /**
     * 调整数字员工自主度分级（L0_READONLY / L1_SUPERVISED / L2_BOUNDED / L3_AUTONOMOUS）。
     * 写审计、失效守卫缓存并发布 `agent.autonomy-changed` 事件。
     */
    fun updateAutonomy(uuid: String, autonomyLevel: String, reason: String? = null): AgentResp

    /**
     * AIC 状态流转 → lifecycle 强制同步（C.2.1 撤销矩阵 AIC→lifecycle 方向，
     * 经 [net.uiam.agent.service.impl.AgentLifecycleLink] 由旧 AIC
     * 登记服务调用）：
     *
     * - REVOKED → RETIRED（全联动：停应用 + 停 SA membership）；
     * - SUSPENDED / REJECTED → SUSPENDED（停应用）；
     * - REGISTERED / PENDING → 无 lifecycle 变更；
     * - 已 RETIRED 为终态不降级；已与目标一致时幂等跳过。
     *
     * - 登记行不存在 → `AGENT_NOT_FOUND`（30030）。
     */
    fun syncFromAic(uuid: String, newAicStatus: String)
}
