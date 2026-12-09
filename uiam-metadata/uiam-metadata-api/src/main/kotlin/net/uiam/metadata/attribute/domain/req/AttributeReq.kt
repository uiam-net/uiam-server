package net.uiam.metadata.attribute.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotEmpty
import jakarta.validation.constraints.Size

/**
 * 创建扩展属性请求
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class CreateAttributeReq(
    @field:NotBlank(message = "字段键不能为空")
    @field:Size(max = 128, message = "字段键长度不能超过128个字符")
    @field:JsonProperty("field_key")
    val fieldKey: String,

    @field:NotBlank(message = "显示名不能为空")
    @field:Size(max = 255, message = "显示名长度不能超过255个字符")
    @field:JsonProperty("display_name")
    val displayName: String,

    /** 类别：custom / label（label 的 valueType 必须为 multiselect） */
    @field:NotBlank(message = "字段类别不能为空")
    @field:Size(max = 32, message = "字段类别长度不能超过32个字符")
    @field:JsonProperty("category")
    val category: String,

    /** 值类型：text / number / date / select / multiselect */
    @field:NotBlank(message = "值类型不能为空")
    @field:Size(max = 32, message = "值类型长度不能超过32个字符")
    @field:JsonProperty("value_type")
    val valueType: String,

    @field:JsonProperty("required")
    val required: Boolean = false,

    @field:JsonProperty("filterable")
    val filterable: Boolean = false,

    @field:JsonProperty("list_visible")
    val listVisible: Boolean = false
)

/**
 * 更新扩展属性请求（patch 语义：null = 不修改）
 *
 * fieldKey / category / valueType 为不可变字段：请求中出现与现值不同的值 → 400；
 * 允许可变字段：displayName / required / filterable / listVisible / sortOrder。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class UpdateAttributeReq(
    @field:Size(max = 128, message = "字段键长度不能超过128个字符")
    @field:JsonProperty("field_key")
    val fieldKey: String? = null,

    @field:Size(max = 32, message = "字段类别长度不能超过32个字符")
    @field:JsonProperty("category")
    val category: String? = null,

    @field:Size(max = 32, message = "值类型长度不能超过32个字符")
    @field:JsonProperty("value_type")
    val valueType: String? = null,

    @field:Size(max = 255, message = "显示名长度不能超过255个字符")
    @field:JsonProperty("display_name")
    val displayName: String? = null,

    @field:JsonProperty("required")
    val required: Boolean? = null,

    @field:JsonProperty("filterable")
    val filterable: Boolean? = null,

    @field:JsonProperty("list_visible")
    val listVisible: Boolean? = null,

    @field:JsonProperty("sort_order")
    val sortOrder: Int? = null
)

/**
 * 创建字段选项请求
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class CreateOptionReq(
    @field:NotBlank(message = "选项名不能为空")
    @field:Size(max = 255, message = "选项名长度不能超过255个字符")
    @field:JsonProperty("label")
    val label: String,

    /** 选项值（缺省时取 label） */
    @field:Size(max = 255, message = "选项值长度不能超过255个字符")
    @field:JsonProperty("value")
    val value: String? = null,

    @field:Size(max = 32, message = "选项颜色长度不能超过32个字符")
    @field:JsonProperty("color")
    val color: String? = null,

    @field:JsonProperty("sort_order")
    val sortOrder: Int? = null
)

/**
 * 更新字段选项请求（patch 语义：null = 不修改）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class UpdateOptionReq(
    @field:Size(max = 255, message = "选项名长度不能超过255个字符")
    @field:JsonProperty("label")
    val label: String? = null,

    @field:Size(max = 255, message = "选项值长度不能超过255个字符")
    @field:JsonProperty("value")
    val value: String? = null,

    @field:Size(max = 32, message = "选项颜色长度不能超过32个字符")
    @field:JsonProperty("color")
    val color: String? = null,

    @field:JsonProperty("sort_order")
    val sortOrder: Int? = null
)

/**
 * 角色字段权限覆盖 upsert 请求
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class RolePermissionUpsertReq(
    @field:JsonProperty("visible")
    val visible: Boolean = true,

    @field:JsonProperty("editable")
    val editable: Boolean = true
)

/**
 * 全量排序请求（fieldUuids 必须恰好覆盖全部启用字段，无重复）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class ReorderAttributesReq(
    @field:NotEmpty(message = "排序列表不能为空")
    @field:JsonProperty("field_uuids")
    val fieldUuids: List<String>
)
