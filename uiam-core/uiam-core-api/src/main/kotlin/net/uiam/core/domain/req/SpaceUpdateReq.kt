package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

import jakarta.validation.constraints.Size

/**
 * 更新空间请求
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class SpaceUpdateReq(
    @field:Size(max = 255, message = "空间名称长度不能超过255个字符")
    @field:JsonProperty("name")
    val name: String? = null,

    @field:Size(max = 500, message = "空间描述长度不能超过500个字符")
    @field:JsonProperty("description")
    val description: String? = null
)
