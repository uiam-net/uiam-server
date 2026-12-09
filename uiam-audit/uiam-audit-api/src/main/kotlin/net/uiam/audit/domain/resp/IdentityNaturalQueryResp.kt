package net.uiam.audit.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 身份域自然语言查询响应（identity-nl-query P17，只读不落库）。
 *
 * LLM 仅负责把自然语言翻译成受限查询意图与参数（解析层钳制）；
 * results 是确定性查询的真实行，interpreted 回显实际下发的参数，同屏可互相校验。
 * 输出描述的是行为与权限状态，不作为授权依据（见 disclaimer）。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
data class IdentityNaturalQueryResp(
    /** 原始自然语言问题 */
    @field:JsonProperty("question")
    val question: String,

    /** 钳制后的查询意图与参数（实际下发给查询层的值） */
    @field:JsonProperty("interpreted")
    val interpreted: InterpretedQuery,

    /** 命中成员总数（不受 limit 截断影响；UNMAPPED 时为 0） */
    @field:JsonProperty("total")
    val total: Long,

    /** 返回的成员条目（受 limit 钳制） */
    @field:JsonProperty("results")
    val results: List<MemberBrief> = emptyList(),

    /** 免责声明：AI 仅翻译查询参数，结果以真实查询行为准，不作为授权依据 */
    @field:JsonProperty("disclaimer")
    val disclaimer: String,

    /** GENERATED | UNMAPPED（无法把问题映射到任何意图） */
    @field:JsonProperty("status")
    val status: String
) {
    /**
     * 解释后的查询意图与参数（已钳制，未使用的维度为 null）
     */
    data class InterpretedQuery(
        /** 查询意图（IdentityQueryIntentEnum code；UNMAPPED 时为 null） */
        @field:JsonProperty("intent")
        val intent: String? = null,

        /** 角色/权限名称关键词（已净化与截断；仅 ROLE_HOLDERS/PERMISSION_HOLDERS 使用） */
        @field:JsonProperty("keyword")
        val keyword: String? = null,

        /** 休眠判定天数（1-365；仅 DORMANT_MEMBERS 使用） */
        @field:JsonProperty("days")
        val days: Int? = null,

        /** 风险标签 code（仅 RISK_LABEL_MEMBERS；null=任意活跃标签） */
        @field:JsonProperty("label_code")
        val labelCode: String? = null,

        /** 返回条数上限（1-50） */
        @field:JsonProperty("limit")
        val limit: Int
    )

    /**
     * 成员 Brief（uuid 键控，uuid-only 契约；意图相关字段按意图填充）
     */
    data class MemberBrief(
        /** 成员 uuid（uuid-only 契约） */
        @field:JsonProperty("uuid")
        val uuid: String? = null,

        /** 登录名 */
        @field:JsonProperty("username")
        val username: String? = null,

        /** 显示名 */
        @field:JsonProperty("display_name")
        val displayName: String? = null,

        /** 成员类型（STANDARD/ADMIN/EXTERNAL/SERVICE_ACCOUNT/POSITION） */
        @field:JsonProperty("member_type")
        val memberType: String? = null,

        /** 状态（1=正常 0=禁用 2=已邀请 3=已拒绝） */
        @field:JsonProperty("status")
        val status: Int? = null,

        /** 最后成功登录时间 ISO-8601（仅 DORMANT_MEMBERS；null=窗口内从未登录） */
        @field:JsonProperty("last_login_at")
        val lastLoginAt: String? = null,

        /** 活跃风险标签 code 列表（仅 RISK_LABEL_MEMBERS） */
        @field:JsonProperty("labels")
        val labels: List<String> = emptyList()
    )
}
