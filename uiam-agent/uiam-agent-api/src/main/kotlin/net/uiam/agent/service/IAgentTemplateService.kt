package net.uiam.agent.service

import net.uiam.agent.domain.req.template.AgentTemplateCreateReq
import net.uiam.agent.domain.req.template.AgentTemplateUpdateReq
import net.uiam.agent.domain.resp.AgentTemplateResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * AI 服务定义（AgentTemplate）服务接口
 *
 * 提供 Agent 模板（权限包 + 行为边界 + 治理默认值）的 CRUD：
 * - 版本化：同 code 的修订走"新版本行"语义（code+version 唯一），本接口
 *   的 update 刻意不改 code/version；
 * - 删除保护：模板被 agent 实例引用时拒绝软删（AGENT_TEMPLATE_IN_USE）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
interface IAgentTemplateService {

    /**
     * 创建模板。
     *
     * 同租户内 code+version 已存在 → `AGENT_CODE_DUPLICATED`（30039）。
     */
    fun create(request: AgentTemplateCreateReq): AgentTemplateResp

    /**
     * 按 UUID 查询（读路径含 tenant_id=0 的系统内置模板——只读，
     * 租户不可修改/删除；update/delete 对系统模板抛 OPERATION_NOT_ALLOWED）
     */
    fun getByUuid(uuid: String): AgentTemplateResp?

    /**
     * 分页查询（统一查询标准：q / filter(RSQL) / sort / page / size）。
     *
     * 基线为「当前租户私有 + tenant_id=0 的系统内置模板」。
     */
    fun pageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AgentTemplateResp>

    /**
     * 更新模板治理元数据（仅 display_name/description/scopes/boundary/
     * risk_level/status）——**不改 code/version**，改版本走新行。
     *
     * 系统内置模板（tenant_id=0）只读：租户侧更新抛 `OPERATION_NOT_ALLOWED`。
     */
    fun update(uuid: String, request: AgentTemplateUpdateReq): AgentTemplateResp?

    /**
     * 软删除模板；被 agent 实例引用时 → `AGENT_TEMPLATE_IN_USE`（30032）。
     *
     * 系统内置模板（tenant_id=0）只读：租户侧删除抛 `OPERATION_NOT_ALLOWED`。
     */
    fun delete(uuid: String): Boolean
}
