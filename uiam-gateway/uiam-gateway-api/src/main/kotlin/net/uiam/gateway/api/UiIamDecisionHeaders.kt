package net.uiam.gateway.api

/**
 * UIAM 决策注入头契约（决策端点 spec §5.4 的常量镜像）。
 *
 * 注意：DecisionService（uiam-agent 模块）持有一份同名常量，两边互为镜像；
 * 权威来源是 spec §5.4——修改任何一侧必须先改 spec 并同步另一侧。
 */
object UiIamDecisionHeaders {
    const val DECISION_ID = "x-uiam-decision-id"
    const val TENANT = "x-uiam-tenant"
    const val SUBJECT = "x-uiam-subject"
    const val PRINCIPAL_TYPE = "x-uiam-principal-type"
    const val ACTOR = "x-uiam-actor"
    const val ACT_CHAIN = "x-uiam-act-chain"
    const val AGENT_ID = "x-uiam-agent-id"
    const val AUTONOMY_LEVEL = "x-uiam-autonomy-level"
    const val DELEGATION_MODE = "x-uiam-delegation-mode"

    /** ext-auth allowed_upstream_headers 的完整白名单（顺序即文档输出顺序）。 */
    val ALL: List<String> = listOf(
        DECISION_ID, TENANT, SUBJECT, PRINCIPAL_TYPE, ACTOR, ACT_CHAIN,
        AGENT_ID, AUTONOMY_LEVEL, DELEGATION_MODE
    )
}
