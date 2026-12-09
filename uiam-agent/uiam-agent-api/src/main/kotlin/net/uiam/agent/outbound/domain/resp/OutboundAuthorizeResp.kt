package net.uiam.agent.outbound.domain.resp

import net.uiam.agent.decision.ProgrammaticRemediation
import java.time.OffsetDateTime

data class OutboundAuthorizeResp(
    val decision: String,
    val decisionId: String,
    val reason: String? = null,
    val obligations: Map<String, Any?>? = null,
    val toolName: String,
    val providerCode: String? = null,
    val credential: OutboundCredentialPayload? = null,
    val consent: OutboundConsentPayload? = null,
    /** 结构化补救指引（与统一 PDP 同构）；ALLOW 为 null。既有 consent / obligations 字段保持不变。 */
    val remediation: ProgrammaticRemediation? = null
)

data class OutboundCredentialPayload(
    val accessToken: String,
    val tokenType: String = "Bearer",
    val expiresAt: OffsetDateTime? = null,
    val scopes: List<String> = emptyList()
)

data class OutboundConsentPayload(
    val authorizeUrl: String,
    val providerCode: String,
    val requiredScopes: List<String> = emptyList(),
    val expiresIn: Long = 600L
)

data class OutboundOAuthStartResp(
    val authorizeUrl: String,
    val state: String,
    val expiresIn: Long = 600L
)
