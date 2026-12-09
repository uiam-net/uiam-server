package net.uiam.authn.flow.service

import net.uiam.authn.flow.domain.req.BindAppFlowReq
import net.uiam.authn.flow.domain.req.BindPolicyReq
import net.uiam.authn.flow.domain.req.BindStageReq
import net.uiam.authn.flow.domain.req.CreateFlowReq
import net.uiam.authn.flow.domain.req.CreatePolicyReq
import net.uiam.authn.flow.domain.req.CreateStageReq
import net.uiam.authn.flow.domain.resp.FlowResp
import net.uiam.authn.flow.domain.resp.PolicyResp
import net.uiam.authn.flow.domain.resp.StageResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 认证流程管理面服务（task-12，spec §6.2 `/admv1/authn-flows|stages|policies`）
 *
 * 三个资源段的 CRUD 与 flow 绑定操作：stage 有序绑定（order_num 空闲校验）、
 * policy 挂载（flow / 流程-阶段绑定二选一，spec §四 ck 恰一的服务层前置）、
 * 系统内置 flow（system=true）禁改禁删。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
interface IFlowAdminService {

    // ---------- flow ----------

    /** 创建流程（slug 租户内唯一，含软删历史行预检——Task 5 裁决） */
    fun createFlow(req: CreateFlowReq): FlowResp

    /** 管理面分页（本期只做 q + 分页；filter/sort 未接） */
    fun listFlows(q: String?, pageNum: Long, pageSize: Long): PageResult<FlowResp>

    /** 按 uuid 查流程（无则 null，由控制器决定 404） */
    fun getFlow(uuid: String): FlowResp?

    /** 全量更新流程（系统内置不可改；改 slug 重新做唯一预检） */
    fun updateFlow(uuid: String, req: CreateFlowReq): FlowResp

    /** 软删流程（系统内置不可删；挂载点级联清理） */
    fun deleteFlow(uuid: String): FlowResp

    /** 绑定 stage 到流程（stage 存在且同租户、order_num 流程内空闲） */
    fun bindStage(flowUuid: String, req: BindStageReq): FlowResp

    /**
     * 挂载 policy：[flowUuid]（flow 级）或 [stageBindingUuid]（binding 级，
     * 须属于 [flowUuid] 指向的流程）二选一；两者都空 → 校验失败
     */
    fun bindPolicy(flowUuid: String?, stageBindingUuid: String?, req: BindPolicyReq): PolicyResp

    /**
     * 解绑 policy（L3）：[stageBindingUuid] 为空 → 解 flow 级挂载；
     * 非空 → 解该流程-阶段绑定上的 binding 级挂载。未挂载 → 404 语义错误
     */
    fun unbindPolicy(flowUuid: String, policyUuid: String, stageBindingUuid: String?)

    // ---------- 应用↔flow 绑定（spec §五 解析链第 2 步） ----------

    /**
     * 应用绑定目标流程（upsert：同 application_id + designation 覆盖旧绑定）。
     * flow_slug 须在该应用所属租户内可达（租户流程优先、系统内置回退，与
     * FlowResolver 同源查询）。返回生效的目标流程视图
     */
    fun bindAppFlow(req: BindAppFlowReq): FlowResp

    /** 解除应用在某用途下的流程绑定（物理删除；绑定不存在 → 404 语义错误） */
    fun unbindAppFlow(appUuid: String, designation: String)

    // ---------- stage ----------

    fun createStage(req: CreateStageReq): StageResp

    fun listStages(q: String?, pageNum: Long, pageSize: Long): PageResult<StageResp>

    fun getStage(uuid: String): StageResp?

    fun updateStage(uuid: String, req: CreateStageReq): StageResp

    fun deleteStage(uuid: String): StageResp

    // ---------- policy ----------

    fun createPolicy(req: CreatePolicyReq): PolicyResp

    fun listPolicies(q: String?, pageNum: Long, pageSize: Long): PageResult<PolicyResp>

    fun getPolicy(uuid: String): PolicyResp?

    fun updatePolicy(uuid: String, req: CreatePolicyReq): PolicyResp

    fun deletePolicy(uuid: String): PolicyResp

    // ---------- 校验 ----------

    /** 条件表达式校验（不落库）：委托 Task 7 评估器 dry-run，返回错误列表，空=合法 */
    fun validateCondition(condition: String): List<String>
}
