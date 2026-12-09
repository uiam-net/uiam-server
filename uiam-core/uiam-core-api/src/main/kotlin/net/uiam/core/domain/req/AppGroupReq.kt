package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

data class AppGroupCreateReq(
    @field:NotBlank(message = "分组名称不能为空")
    @field:Size(min = 1, max = 100)
    @field:JsonProperty("name")
    val name: String,

    @field:Size(max = 50)
    @field:JsonProperty("code")
    val code: String? = null,

    @field:Size(max = 500)
    @field:JsonProperty("description")
    val description: String? = null,
)

data class AppGroupUpdateReq(
    @field:Size(min = 1, max = 100)
    @field:JsonProperty("name")
    val name: String? = null,

    @field:JsonProperty("description")
    val description: String? = null,

    @field:JsonProperty("status")
    val status: Int? = null,
)
