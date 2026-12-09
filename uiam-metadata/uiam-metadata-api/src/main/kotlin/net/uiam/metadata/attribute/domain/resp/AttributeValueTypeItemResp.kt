package net.uiam.metadata.attribute.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 字段值类型字典项响应 DTO。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
data class AttributeValueTypeItemResp(
    /** 类型代码（string/number/boolean/multiselect…） */
    val code: String,
    /** 是否选项型（存量 wire 字段名为 snake_case，保兼容） */
    @JsonProperty("option_based")
    val optionBased: Boolean
)
