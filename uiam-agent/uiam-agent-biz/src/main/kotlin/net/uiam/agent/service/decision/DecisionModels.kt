package net.uiam.agent.service.decision

/**
 * 网关决策端点（/v1/decisions）契约模型（spec §5）。
 *
 * 契约对象是网关（ext_authz 语义：2xx = allow，401/403 = deny），
 * body 为排障信息、网关不消费；注入头由网关经 allowed_upstream_headers 透传上游。
 */

/** 一次决策请求的输入要素（均来自网关 forward_auth 转发）。 */
data class DecisionInput(
    /** 原请求路径（x-envoy-original-path）。 */
    val originalPath: String,
    /** 原请求方法（x-envoy-original-method）。 */
    val originalMethod: String,
    /** 路由级 resource indicator（x-uiam-resource，RFC 8707 语义），可选。 */
    val resourceHeader: String?,
    /** with_request_body 转发的 JSON-RPC 2.0 原文，可选。 */
    val body: String?,
    /** 动作级 HITL 一次性 Execution Mandate（X-Execution-Mandate），可选。 */
    val mandateToken: String? = null,
    /** 单任务追踪标识（X-Biz-Ref），用于 per_run_limit 行为预算，可选。 */
    val bizRef: String? = null
)

/** 决策结果：HTTP 状态码即决策；UUID-only 契约（注入头无雪花 Long id）。 */
data class DecisionResult(
    /** 决策唯一标识（uuid），UIAM 审计 / 网关日志 / 上游日志的三方关联键。 */
    val decisionId: String,
    /** true = allow（200），false = deny（401/403）。 */
    val allowed: Boolean,
    /** 200 / 401 / 403。 */
    val httpStatus: Int,
    /**
     * deny 原因码（TOKEN_MISSING / AUD_MISSING / AUD_MISMATCH / AIC_SUSPENDED /
     * AIC_REVOKED / AIC_NOT_ACTIVE / TOOL_NOT_FOUND / TOOL_DISABLED /
     * PERMISSION_DENIED / TENANT_MISSING）；allow 时 null。
     */
    val reason: String?,
    /** tools/call 解析出的工具名；令牌级决策为 null。 */
    val tool: String?,
    /** allow 时的上游注入头（x-uiam-*）；deny 时仅含 x-uiam-decision-id。 */
    val injectHeaders: Map<String, String>,
    /** Remediation 协议态（ALLOW / DENY / APPROVAL_REQUIRED / BUDGET_EXCEEDED / CONSENT_REQUIRED） */
    val remediation: String? = null,
    /** Remediation 附加数据（如 approval_id / approval_url / retry_after_seconds） */
    val remediationData: Map<String, Any?> = emptyMap(),
    /** ALLOW 附加义务指令（如 max_rows / mask_fields） */
    val obligations: Map<String, Any?> = emptyMap()
)
