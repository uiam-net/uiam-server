package net.uiam.agent.domain.req

/**
 * Agent 工具调用轨迹解读请求（agent-toolcall-digest P10）
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class AgentToolCallDigestReq(
    /** 统计窗口天数（缺省 7，服务端钳制 1-90） */
    val days: Int? = null
)
