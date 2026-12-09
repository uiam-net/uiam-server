package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.OffsetDateTime

data class AppGroupResp(
    @field:JsonProperty("id")
    val id: String? = null,

    @field:JsonIgnore
    val internalId: Long? = null,

    @field:JsonProperty("name")
    val name: String? = null,

    @field:JsonProperty("code")
    val code: String? = null,

    @field:JsonProperty("description")
    val description: String? = null,

    @field:JsonProperty("status")
    val status: Int? = null,

    @field:JsonProperty("app_count")
    val appCount: Int = 0,

    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime? = null,

    @field:JsonProperty("updated_at")
    val updatedAt: OffsetDateTime? = null,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
