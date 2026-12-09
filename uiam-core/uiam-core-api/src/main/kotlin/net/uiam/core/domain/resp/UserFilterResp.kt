package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import tools.jackson.databind.JsonNode
import java.time.OffsetDateTime

/**
 * 保存筛选响应（Task 15）。
 *
 * uuid 寻址；owner 是会话用户本人，无需回显；
 * 内部雪花 id / owner_user_id 不外泄。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class UserFilterResp(
    @field:JsonProperty("uuid")
    val uuid: String?,

    @field:JsonProperty("name")
    val name: String?,

    /** 搜索条件 JSON（含 root 条件树，与 /admv1/users/search 请求体同构） */
    @field:JsonProperty("filter")
    val filter: JsonNode?,

    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime?,

    @field:JsonProperty("updated_at")
    val updatedAt: OffsetDateTime?
)
