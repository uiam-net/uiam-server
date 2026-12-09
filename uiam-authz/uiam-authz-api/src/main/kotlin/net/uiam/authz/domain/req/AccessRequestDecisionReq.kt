package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.Size
import java.io.Serializable

/**
 * 访问申请裁定请求（access-request S7，批准/拒绝共用）。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
data class AccessRequestDecisionReq(

    /** 裁定说明（拒绝时建议填写） */
    @field:Size(max = 500)
    @field:JsonProperty("decision_note")
    val decisionNote: String? = null,
) : Serializable
