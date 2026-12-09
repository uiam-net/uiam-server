package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 员工标签 AI 建议响应（member-tag-suggestions P3，只读不落库）。
 *
 * LLM 依据成员资料 + 空间标签体系建议应挂标签值；确认后经既有
 * PUT /admv1/users/{uuid}/attribute-values 回写（generate-only 模式）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class MemberTagSuggestionResp(
    /** 成员 uuid */
    @field:JsonProperty("member_id")
    val memberId: String,

    /** 显示名（空则回退 username） */
    @field:JsonProperty("member_name")
    val memberName: String,

    /** 建议标签（字段维度；LLM 未建议的字段不出现） */
    @field:JsonProperty("tags")
    val tags: List<TagSuggestion> = emptyList()
) {
    /** 单个标签字段的建议 */
    data class TagSuggestion(
        /** 属性字段 uuid（attribute-values 回写键） */
        @field:JsonProperty("field_id")
        val fieldId: String,

        /** 字段显示名 */
        @field:JsonProperty("field_name")
        val fieldName: String,

        /** 建议选项（uuid + label，console 表单直用） */
        @field:JsonProperty("options")
        val options: List<TagOption> = emptyList()
    )

    /** 建议选项值 */
    data class TagOption(
        /** 选项 uuid（multiselect 表单值） */
        @field:JsonProperty("uuid")
        val uuid: String,

        /** 选项显示名 */
        @field:JsonProperty("label")
        val label: String
    )
}
