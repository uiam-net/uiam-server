package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 用户统计响应
 *
 * @author UIAM Team
 */
data class UserStatsResp(
    @field:JsonProperty("total")
    val total: Int = 0,

    @field:JsonProperty("active")
    val active: Int = 0,

    @field:JsonProperty("suspended")
    val suspended: Int = 0,

    @field:JsonProperty("invited")
    val invited: Int = 0,

    @field:JsonProperty("by_type")
    val byType: Map<String, Int> = emptyMap()
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
