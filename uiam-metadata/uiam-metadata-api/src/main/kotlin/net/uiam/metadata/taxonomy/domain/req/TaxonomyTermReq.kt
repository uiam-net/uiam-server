package net.uiam.metadata.taxonomy.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 创建分类词条请求
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class CreateTaxonomyTermReq(
    /** 父词条 uuid（null = 根词条） */
    @field:Size(max = 36, message = "父词条 uuid 长度不能超过36个字符")
    @field:JsonProperty("parent_uuid")
    val parentUuid: String? = null,

    @field:NotBlank(message = "词条名称不能为空")
    @field:Size(max = 128, message = "词条名称长度不能超过128个字符")
    @field:JsonProperty("name")
    val name: String,

    @field:Size(max = 512, message = "描述长度不能超过512个字符")
    @field:JsonProperty("description")
    val description: String? = null,

    /** taxonomy 内子类型判别（可空） */
    @field:Size(max = 32, message = "子类型长度不能超过32个字符")
    @field:JsonProperty("category")
    val category: String? = null,

    @field:JsonProperty("sort")
    val sort: Int? = null
)

/**
 * 更新分类词条请求（patch 语义：null = 不修改；parentUuid 非空且不等于现值 = 移动节点）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class UpdateTaxonomyTermReq(
    /** 新父词条 uuid（null = 不移动；传空串视为置为根，见控制器约定） */
    @field:Size(max = 36, message = "父词条 uuid 长度不能超过36个字符")
    @field:JsonProperty("parent_uuid")
    val parentUuid: String? = null,

    @field:NotBlank(message = "词条名称不能为空")
    @field:Size(max = 128, message = "词条名称长度不能超过128个字符")
    @field:JsonProperty("name")
    val name: String,

    @field:Size(max = 512, message = "描述长度不能超过512个字符")
    @field:JsonProperty("description")
    val description: String? = null,

    @field:Size(max = 32, message = "子类型长度不能超过32个字符")
    @field:JsonProperty("category")
    val category: String? = null,

    @field:JsonProperty("sort")
    val sort: Int? = null
)

/**
 * 词条平铺过滤查询
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class TaxonomyTermQuery(
    /** 仅返回该父节点的直接子节点（null = 不过滤） */
    val parentUuid: String? = null,

    /** 子类型过滤（null = 不过滤） */
    val category: String? = null,

    /** 名称/描述模糊过滤（null = 不过滤） */
    val q: String? = null
)
