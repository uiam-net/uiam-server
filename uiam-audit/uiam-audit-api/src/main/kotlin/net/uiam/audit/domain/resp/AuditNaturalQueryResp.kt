package net.uiam.audit.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 审计日志自然语言查询响应（audit-nl-query P8，只读不落库）。
 *
 * LLM 仅负责把自然语言翻译成受限查询参数；logs 是真实查询行，
 * interpreted 回显钳制后的参数，与结果同屏可互相校验。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class AuditNaturalQueryResp(
    /** 原始自然语言问题 */
    @field:JsonProperty("question")
    val question: String,

    /** 钳制后的结构化查询参数（实际下发给查询层的值） */
    @field:JsonProperty("interpreted")
    val interpreted: InterpretedQuery,

    /** 命中总数（时间窗内） */
    @field:JsonProperty("total")
    val total: Long,

    /** 返回的日志条目（受 limit 钳制） */
    @field:JsonProperty("logs")
    val logs: List<AuditLogBrief> = emptyList(),

    /** 免责声明：AI 仅翻译查询参数，结果以真实查询行为准 */
    @field:JsonProperty("disclaimer")
    val disclaimer: String,

    /** 状态：GENERATED */
    @field:JsonProperty("status")
    val status: String
) {
    /**
     * 解释后的查询参数（已钳制，缺省过滤为 null）
     */
    data class InterpretedQuery(
        /** 审计类型（AuditTypeEnum code，未识别为 null） */
        @field:JsonProperty("audit_type")
        val auditType: String? = null,

        /** 操作类型（AuditActionEnum code，未识别为 null） */
        @field:JsonProperty("action")
        val action: String? = null,

        /** 结果（SUCCESS/FAILURE/PARTIAL，未识别为 null） */
        @field:JsonProperty("result")
        val result: String? = null,

        /** 模块精确匹配 */
        @field:JsonProperty("module")
        val module: String? = null,

        /** 关键词模糊匹配（模块/描述/用户名） */
        @field:JsonProperty("keyword")
        val keyword: String? = null,

        /** 操作人（精确，服务端解析内部 id） */
        @field:JsonProperty("username")
        val username: String? = null,

        /** 时间窗：最近 N 小时（1-720） */
        @field:JsonProperty("hours_back")
        val hoursBack: Int,

        /** 返回条数上限（1-50） */
        @field:JsonProperty("limit")
        val limit: Int
    )

    /**
     * 日志条目 Brief（子集视图，uuid 键控，不透出请求体等大字段）
     */
    data class AuditLogBrief(
        /** 日志 uuid（uuid-only 契约） */
        @field:JsonProperty("uuid")
        val uuid: String? = null,

        /** 发生时间（ISO-8601） */
        @field:JsonProperty("created_at")
        val createdAt: String? = null,

        /** 审计类型 */
        @field:JsonProperty("audit_type")
        val auditType: String? = null,

        /** 操作类型 */
        @field:JsonProperty("action")
        val action: String? = null,

        /** 模块 */
        @field:JsonProperty("module")
        val module: String? = null,

        /** 操作人用户名 */
        @field:JsonProperty("username")
        val username: String? = null,

        /** 结果（SUCCESS/FAILURE/PARTIAL） */
        @field:JsonProperty("result")
        val result: String? = null,

        /** 客户端 IP */
        @field:JsonProperty("client_ip")
        val clientIp: String? = null,

        /** 描述（服务端截断） */
        @field:JsonProperty("description")
        val description: String? = null
    )
}
