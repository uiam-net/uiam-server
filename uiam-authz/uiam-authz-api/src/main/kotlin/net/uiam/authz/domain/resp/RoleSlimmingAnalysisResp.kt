package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 角色瘦身分析（role-mining S6，LLM 顾问）。
 *
 * 确定性矩阵（[RolePermissionUsageRowResp]）喂给 LLM 产出的按角色建议；
 * LLM 输出经白名单钳制（角色/权限引用必须来自矩阵），建议零写入，人工确认后
 * 走既有赋权接口保存。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
data class RoleSlimmingAnalysisResp(

    /** 观察窗口天数 */
    @field:JsonProperty("window_days")
    val windowDays: Int = 30,

    /** 进入分析的角色数（截断后） */
    @field:JsonProperty("considered_roles")
    val consideredRoles: Int = 0,

    /** 进入分析的矩阵行数（截断后） */
    @field:JsonProperty("considered_rows")
    val consideredRows: Int = 0,

    /** 矩阵超帽被截断（结论可能不完整） */
    @field:JsonProperty("truncated")
    val truncated: Boolean = false,

    /** 总体分析说明 */
    @field:JsonProperty("summary")
    val summary: String? = null,

    /** 按角色瘦身建议 */
    @field:JsonProperty("recommendations")
    val recommendations: List<RoleSlimmingRecommendation> = emptyList(),

    /** 免责声明（含 holders-usage 归因口径说明） */
    @field:JsonProperty("disclaimer")
    val disclaimer: String? = null,

    /** 状态：GENERATED */
    @field:JsonProperty("status")
    val status: String? = null,
) : Serializable {

    /** 单角色瘦身建议 */
    data class RoleSlimmingRecommendation(

        /** 角色 uuid */
        @field:JsonProperty("role_uuid")
        val roleUuid: String? = null,

        /** 角色码 */
        @field:JsonProperty("role_code")
        val roleCode: String? = null,

        /** 角色名 */
        @field:JsonProperty("role_name")
        val roleName: String? = null,

        /** 持有者数 */
        @field:JsonProperty("holder_count")
        val holderCount: Int = 0,

        /** KEEP=保留 / TRIM=建议瘦身（移除未使用权限） */
        @field:JsonProperty("verdict")
        val verdict: String? = null,

        /** 建议移除（从未使用）的权限 */
        @field:JsonProperty("unused_permissions")
        val unusedPermissions: List<PermissionBrief> = emptyList(),

        /** 边界（窗口内休眠）权限，人工酌情 */
        @field:JsonProperty("borderline_permissions")
        val borderlinePermissions: List<PermissionBrief> = emptyList(),

        /** AI 理由 */
        @field:JsonProperty("rationale")
        val rationale: String? = null,
    ) : Serializable

    /** 权限简引（code + 名称） */
    data class PermissionBrief(

        /** 权限码 */
        @field:JsonProperty("code")
        val code: String? = null,

        /** 权限名 */
        @field:JsonProperty("name")
        val name: String? = null,
    ) : Serializable
}
