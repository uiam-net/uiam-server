package net.uiam.metadata.attribute.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 扩展属性响应（uuid 寻址，内部雪花 id 不外泄）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class AttributeResp(
    @field:JsonProperty("uuid")
    val uuid: String?,

    @field:JsonProperty("field_key")
    val fieldKey: String?,

    @field:JsonProperty("display_name")
    val displayName: String?,

    @field:JsonProperty("category")
    val category: String?,

    @field:JsonProperty("value_type")
    val valueType: String?,

    @field:JsonProperty("required")
    val required: Boolean,

    @field:JsonProperty("filterable")
    val filterable: Boolean,

    @field:JsonProperty("list_visible")
    val listVisible: Boolean,

    @field:JsonProperty("source")
    val source: String?,

    @field:JsonProperty("sort_order")
    val sortOrder: Int,

    /** 选项列表：仅 select / multiselect 字段返回，其余类型为 null */
    @field:JsonProperty("options")
    val options: List<AttributeOptionResp>?
)

/**
 * 扩展属性选项响应
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class AttributeOptionResp(
    @field:JsonProperty("uuid")
    val uuid: String?,

    @field:JsonProperty("label")
    val label: String?,

    @field:JsonProperty("value")
    val value: String?,

    @field:JsonProperty("color")
    val color: String?,

    @field:JsonProperty("sort_order")
    val sortOrder: Int
)

/**
 * 扩展属性角色覆盖行响应
 *
 * uuid 寻址契约：覆盖行内部以雪花 roleId 存储，响应经
 * [net.uiam.core.service.authz.IRoleUuidResolver] 反查回填 role_uuid；
 * 角色已被删除的陈旧行跳过不输出，内部雪花 id 不外泄。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class AttributeRolePermissionResp(
    @field:JsonProperty("role_uuid")
    val roleUuid: String,

    @field:JsonProperty("visible")
    val visible: Boolean,

    @field:JsonProperty("editable")
    val editable: Boolean
)
