package net.uiam.agent.outbound.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import java.time.OffsetDateTime

data class OutboundToolAuthzResp(
    val id: String? = null,
    @field:JsonIgnore
    val internalId: Long? = null,
    val toolName: String? = null,
    val agentUuid: String? = null,
    @field:JsonIgnore
    val internalAgentId: Long? = null,
    val subjectType: String? = null,
    val subjectUuid: String? = null,
    @field:JsonIgnore
    val internalSubjectId: Long? = null,
    val effect: String? = null,
    val outboundProviderCode: String? = null,
    val status: Int? = null,
    val createdAt: OffsetDateTime? = null
)
