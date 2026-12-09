package net.uiam.bridge.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 云端代理调用响应（POST /v1/bridge/sources/{uuid}/proxy-invoke，HTTP 200 信封）。
 *
 * - PDP 非 ALLOW / adapter 业务错 → `{ allowed=false, reason_code, remediation }`；
 * - ALLOW 且隧道应答 → `{ allowed=true, status_code?, headers?, data?, body_base64? }`
 *   （adapter 应答键原样拷贝）。
 *
 * @author UIAM Team
 */
data class BridgeProxyInvokeResp(

    /** 是否已放行（PDP ALLOW 且主体检查通过的调用才有 true） */
    @field:JsonProperty("allowed")
    val allowed: Boolean,

    /** PDP 决策 id（溯源用） */
    @field:JsonProperty("decision_id")
    val decisionId: String? = null,

    /** 拒绝/失败原因码（PDP reason_code、erp_error 等） */
    @field:JsonProperty("reason_code")
    val reasonCode: String? = null,

    /** 机器可执行补救指引（PDP remediation 或 adapter 错误明细 adapter_code/adapter_message） */
    @field:JsonProperty("remediation")
    val remediation: Map<String, Any?>? = null,

    /** ERP 侧 HTTP 状态码（adapter 应答原样） */
    @field:JsonProperty("status_code")
    val statusCode: Int? = null,

    /** ERP 侧响应头（adapter 应答原样） */
    @field:JsonProperty("headers")
    val headers: Map<String, String>? = null,

    /** ERP 侧响应数据（adapter 应答原样） */
    @field:JsonProperty("data")
    val data: Any? = null,

    /** ERP 侧响应体（base64，adapter 应答原样） */
    @field:JsonProperty("body_base64")
    val bodyBase64: String? = null,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
