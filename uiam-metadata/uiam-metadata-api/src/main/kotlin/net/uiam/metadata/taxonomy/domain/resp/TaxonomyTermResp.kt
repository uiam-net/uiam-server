package net.uiam.metadata.taxonomy.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.time.LocalDateTime

/**
 * 分类词条响应（uuid 寻址，内部雪花 id 不外泄）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class TaxonomyTermResp(
    @field:JsonProperty("uuid")
    val uuid: String?,

    @field:JsonProperty("taxonomy")
    val taxonomy: String?,

    @field:JsonProperty("category")
    val category: String?,

    @field:JsonProperty("parent_uuid")
    val parentUuid: String?,

    @field:JsonProperty("name")
    val name: String?,

    @field:JsonProperty("description")
    val description: String?,

    @field:JsonProperty("status")
    val status: String?,

    @field:JsonProperty("sort")
    val sort: Int,

    @field:JsonProperty("created_at")
    val createdAt: LocalDateTime? = null,

    /** 子词条（仅 tree() 组树时填充；平铺列表恒为空） */
    @field:JsonProperty("children")
    val children: List<TaxonomyTermResp> = emptyList()
)
