package net.uiam.bridge.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size

/**
 * 云端代理调用请求（租户主体 → POST /v1/bridge/sources/{uuid}/proxy-invoke，Task 11）。
 *
 * 调用方是租户主体自身（人类 / 数字员工 JWT），**不是**该源的 Sidecar M2M 凭证
 * （sidecar 凭证只允许走 BridgeSourceGuard 守卫的运行面端点）。
 *
 * `operation` / `risk_level` 为调用方声明值，PDP 按声明值裁决（known limitation）；
 * `http` 块可选——非 HTTP 透传的 ERP 动作可以不带。
 *
 * @author UIAM Team
 */
data class BridgeProxyInvokeReq(

    /** ERP 操作名（PDP 工具名；1..100 字符） */
    @field:NotBlank(message = "operation 不能为空")
    @field:Size(min = 1, max = 100, message = "operation 长度必须在 1 到 100 个字符之间")
    @field:JsonProperty("operation")
    val operation: String,

    /** 风险等级（PDP risk 维度）：read / write / destructive */
    @field:NotBlank(message = "risk_level 不能为空")
    @field:Pattern(regexp = "read|write|destructive", message = "risk_level 必须是 read / write / destructive 之一")
    @field:JsonProperty("risk_level")
    val riskLevel: String,

    /** 发起调用的数字员工 uuid（缺席时回落 JWT `agent_id` claim；人类调用方可空） */
    @field:JsonProperty("agent_uuid")
    val agentUuid: String? = null,

    /** 被代理主体 membership uuid（缺席时按调用方自身主体执行；PDP 主体绑定守卫适用） */
    @field:JsonProperty("subject_membership_uuid")
    val subjectMembershipUuid: String? = null,

    /** ERP 操作参数（PDP 与 adapter 透传；严禁入日志/审计） */
    @field:JsonProperty("args")
    val args: Map<String, Any?>? = null,

    /** Execution Mandate token（HITL 放行凭证；缺席时回落 `X-Uiam-Mandate-Token` 请求头） */
    @field:JsonProperty("mandate_token")
    val mandateToken: String? = null,

    /** HTTP 透传块（可选） */
    @field:Valid
    @field:JsonProperty("http")
    val http: BridgeProxyHttpReq? = null,
)

/**
 * HTTP 透传块（erp.proxy_invoke 载荷 `http` 键的调用方输入）。
 *
 * `method` 原样进隧道载荷 `http.method`（修复轮补齐：adapter 需要知道调用方式）；
 * `headers` 中的保留头（authorization / proxy-authorization / host / cookie /
 * `x-uiam-` 前缀）在服务端剔除后才进隧道帧。
 *
 * @author UIAM Team
 */
data class BridgeProxyHttpReq(

    /** HTTP 方法（GET/POST/…，载荷中原样携带） */
    @field:JsonProperty("method")
    val method: String? = null,

    /** 路径（≤ 2048 字符） */
    @field:Size(max = 2048, message = "path 长度不能超过 2048 个字符")
    @field:JsonProperty("path")
    val path: String? = null,

    /** 查询串（≤ 2048 字符） */
    @field:Size(max = 2048, message = "query 长度不能超过 2048 个字符")
    @field:JsonProperty("query")
    val query: String? = null,

    /** 调用方附加头（≤ 50 个；保留头服务端剔除） */
    @field:Size(max = 50, message = "headers 数量不能超过 50 个")
    @field:JsonProperty("headers")
    val headers: Map<String, String>? = null,

    /** 请求体（base64，≤ 512 000 字符） */
    @field:Size(max = 512000, message = "body_base64 长度不能超过 512000 个字符")
    @field:JsonProperty("body_base64")
    val bodyBase64: String? = null,
)
