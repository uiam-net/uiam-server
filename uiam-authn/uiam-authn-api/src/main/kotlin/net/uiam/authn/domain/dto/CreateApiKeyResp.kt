package net.uiam.authn.domain.dto

import com.fasterxml.jackson.annotation.JsonIgnore
import java.time.OffsetDateTime

data class CreateApiKeyResp(
    val id: String,
    @field:JsonIgnore
    val internalId: Long? = null,
    val name: String,
    /** 完整 Key，只返回一次 */
    val key: String,
    val prefix: String,
    val preview: String,
    val expiresAt: OffsetDateTime?,
    val createdAt: OffsetDateTime,
    val warning: String = "请立即复制此 Key，关闭后将无法再次查看完整内容"
)
