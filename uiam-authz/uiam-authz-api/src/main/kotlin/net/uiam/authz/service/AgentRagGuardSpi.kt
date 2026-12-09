package net.uiam.authz.service

/**
 * RAG 过滤链路解析 Agent 生命周期与密级天花板的跨模块 SPI（ADR-5 / P1 闭环）。
 * 保持 uiam-authz 不反向依赖 uiam-agent，由 uiam-agent-biz 提供实现 Bean。
 */
data class AgentRagGuardInfo(
    val active: Boolean,
    val maxDataClassification: String? = null,
    val spaceId: Long? = null
)

interface AgentRagGuardSpi {
    fun resolve(tenantId: Long, agentUuid: String): AgentRagGuardInfo?
}
