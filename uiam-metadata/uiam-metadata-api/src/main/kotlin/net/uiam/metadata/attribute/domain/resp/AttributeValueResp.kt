package net.uiam.metadata.attribute.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 成员扩展属性值响应 DTO
 *
 * uuid 寻址（无雪花 id 外泄）；value 为存储形态
 * （TEXT string / NUMBER number / DATE string / SELECT string / MULTISELECT array）。
 * 孤儿值（选项已软删/翻译不到）value 原样返回、optionUuid(s) = null。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class AttributeValueResp(
    /** 字段 uuid */
    @field:JsonProperty("field_uuid")
    val fieldUuid: String,

    /** 字段键 */
    @field:JsonProperty("field_key")
    val fieldKey: String,

    /** 显示名 */
    @field:JsonProperty("display_name")
    val displayName: String,

    /** 类别：custom / label */
    @field:JsonProperty("category")
    val category: String,

    /** 值类型：text / number / date / select / multiselect */
    @field:JsonProperty("value_type")
    val valueType: String,

    /** 存储形态的值 */
    @field:JsonProperty("value")
    val value: Any?,

    /** SELECT 时的选项 uuid（孤儿值 = null） */
    @field:JsonProperty("option_uuid")
    val optionUuid: String? = null,

    /** MULTISELECT 时的选项 uuid 集合（含孤儿元素 = null） */
    @field:JsonProperty("option_uuids")
    val optionUuids: List<String>? = null,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
