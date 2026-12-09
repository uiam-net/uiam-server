package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 角色权限变更影响说明响应（role-change-impact P7，只读不落库）
 *
 * 确定性 diff（新增/移除/持有人数）与 LLM 叙述同屏回传，叙述可被清单校验。
 * 保存仍走既有权限分配接口；本接口零写入。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class RoleChangeImpactResp(
    /** 角色 uuid */
    @field:JsonProperty("role_id")
    val roleId: String,

    /** 角色代码 */
    @field:JsonProperty("role_code")
    val roleCode: String,

    /** 角色名称 */
    @field:JsonProperty("role_name")
    val roleName: String,

    /** 新增权限（相对当前集） */
    @field:JsonProperty("added")
    val added: List<PermissionBrief> = emptyList(),

    /** 移除权限（相对当前集） */
    @field:JsonProperty("removed")
    val removed: List<PermissionBrief> = emptyList(),

    /** 受影响持有人数 */
    @field:JsonProperty("holder_count")
    val holderCount: Int,

    /** LLM 影响说明（中文，客观描述差异可见事实） */
    @field:JsonProperty("impact_summary")
    val impactSummary: String,

    /** 风险提示（最多 5 条，无则为空） */
    @field:JsonProperty("risk_items")
    val riskItems: List<String> = emptyList(),

    /** 免责声明：AI 依据差异清单生成，清单以 added/removed 为准 */
    @field:JsonProperty("disclaimer")
    val disclaimer: String,

    /** 生成状态：GENERATED / NO_CHANGE */
    @field:JsonProperty("status")
    val status: String
) {
    /** 权限简报（code + 显示名，目录缺失时 name 回退 code） */
    data class PermissionBrief(
        @field:JsonProperty("code")
        val code: String,

        @field:JsonProperty("name")
        val name: String
    )
}
