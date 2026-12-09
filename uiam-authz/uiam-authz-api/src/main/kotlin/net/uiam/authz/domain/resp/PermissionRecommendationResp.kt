package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 权限集推荐响应（perm-recommend P9，只读不落库）。
 *
 * LLM 只能从给定权限目录里选（解析层白名单钳制）；推荐结果由管理员
 * 确认后并入勾选，保存仍走既有赋权接口。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class PermissionRecommendationResp(
    /** 原始需求描述 */
    @field:JsonProperty("requirement")
    val requirement: String,

    /** LLM 推荐说明（选了什么、为什么，或为何无匹配） */
    @field:JsonProperty("summary")
    val summary: String,

    /** 推荐项（uuid 与赋权接口/权限树勾选键同键空间） */
    @field:JsonProperty("recommendations")
    val recommendations: List<PermissionRecommendationItem> = emptyList(),

    /** 实际喂给 LLM 的目录条数 */
    @field:JsonProperty("considered_count")
    val consideredCount: Int,

    /** 目录超过上限被截断（推荐可能不完整） */
    @field:JsonProperty("truncated")
    val truncated: Boolean,

    /** 免责声明 */
    @field:JsonProperty("disclaimer")
    val disclaimer: String,

    /** 状态：GENERATED */
    @field:JsonProperty("status")
    val status: String
) {
    /**
     * 单条推荐：权限 + 推荐理由
     */
    data class PermissionRecommendationItem(
        @field:JsonProperty("permission")
        val permission: PermissionBrief,

        @field:JsonProperty("reason")
        val reason: String
    )

    /**
     * 权限简报（uuid 键控）
     */
    data class PermissionBrief(
        @field:JsonProperty("uuid")
        val uuid: String? = null,

        @field:JsonProperty("code")
        val code: String = "",

        @field:JsonProperty("name")
        val name: String = "",

        /** 类型：menu/button/api/data */
        @field:JsonProperty("type")
        val type: String? = null
    )
}
