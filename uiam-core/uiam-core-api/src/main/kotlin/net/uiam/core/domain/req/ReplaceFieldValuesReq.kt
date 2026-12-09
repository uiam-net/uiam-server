package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 替换成员扩展属性值请求
 *
 * body 形如 `{"values": {"<fieldUuid>": v}}`；值为 null/""/空数组 = 删除该字段值。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class ReplaceFieldValuesReq(
    /** fieldUuid → 值 */
    @field:JsonProperty("values")
    val values: Map<String, Any?> = emptyMap()
)
