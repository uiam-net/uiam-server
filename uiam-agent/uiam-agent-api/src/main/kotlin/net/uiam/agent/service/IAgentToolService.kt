package net.uiam.agent.service

import net.uiam.agent.domain.req.CreateAgentToolReq
import net.uiam.agent.domain.req.UpdateAgentToolReq
import net.uiam.agent.domain.resp.AgentToolResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * MCP 工具服务接口
 *
 * 提供工具 CRUD 与「当前主体可见工具」查询（用于 MCP tools/list）。
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
interface IAgentToolService {

    /**
     * 创建工具
     */
    fun create(request: CreateAgentToolReq): AgentToolResp

    /**
     * 按 Snowflake 主键查询
     */
    fun getById(id: Long): AgentToolResp?

    /**
     * 按 UUID 查询
     */
    fun getByUuid(uuid: String): AgentToolResp?

    /**
     * 按租户 + 工具名查询（MCP tools/call 用）
     */
    fun getByTenantAndName(tenantId: Long, name: String): AgentToolResp?

    /**
     * 分页查询当前租户下的工具（统一查询标准）。
     *
     * @param filter AND-only RSQL（白名单编译，非法输入报 INVALID_PARAMETER）
     * @param q 关键词（大小写不敏感 contains）
     * @param sort 排序（`a,-b` 逗号分隔，白名单校验）
     */
    fun pageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AgentToolResp>

    /**
     * 更新工具
     */
    fun update(uuid: String, request: UpdateAgentToolReq): AgentToolResp?

    /**
     * 软删除工具
     */
    fun delete(uuid: String): Boolean

    /**
     * 列出当前主体有权限调用的工具（MCP tools/list 用）。
     *
     * 查询当前租户下启用的工具，并过滤出 required_permission 在当前主体 authorities
     * （`PERM_{required_permission}`）中的工具。
     */
    fun listToolsForCurrentSubject(): List<AgentToolResp>
}
