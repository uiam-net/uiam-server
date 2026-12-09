package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 离职交接检查单响应（offboarding P13，只读不落库）。
 *
 * 确定性资产盘点（角色/API keys/负责部门/身份源绑定，全部真实查询行）
 * 与 LLM 移交叙事同屏回传：叙述可被清单校验。处置动作仍走既有端点。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class OffboardingChecklistResp(
    /** 成员 uuid */
    @field:JsonProperty("user_id")
    val userId: String,

    /** 用户名 */
    @field:JsonProperty("username")
    val username: String?,

    /** 显示名 */
    @field:JsonProperty("display_name")
    val displayName: String?,

    /** 持有角色 */
    @field:JsonProperty("roles")
    val roles: List<RoleItem> = emptyList(),

    /** 名下 API keys */
    @field:JsonProperty("api_keys")
    val apiKeys: List<ApiKeyItem> = emptyList(),

    /** 担任负责人的部门 */
    @field:JsonProperty("led_departments")
    val ledDepartments: List<DepartmentItem> = emptyList(),

    /** 身份源绑定 */
    @field:JsonProperty("identity_bindings")
    val identityBindings: List<BindingItem> = emptyList(),

    /** 身份源绑定查询端口是否可用（connector 模块未装配时 false，该 section 不完整） */
    @field:JsonProperty("bindings_available")
    val bindingsAvailable: Boolean,

    /** LLM 移交摘要（中文，只引用给定事实） */
    @field:JsonProperty("summary")
    val summary: String,

    /** 需要交接关注的点（最多 5 条） */
    @field:JsonProperty("risk_items")
    val riskItems: List<String> = emptyList(),

    /** 免责声明 */
    @field:JsonProperty("disclaimer")
    val disclaimer: String,

    /** 状态：GENERATED */
    @field:JsonProperty("status")
    val status: String
) {
    /** 角色条目 */
    data class RoleItem(
        @field:JsonProperty("code")
        val code: String? = null,

        @field:JsonProperty("name")
        val name: String? = null
    )

    /** API key 条目 */
    data class ApiKeyItem(
        @field:JsonProperty("name")
        val name: String? = null,

        @field:JsonProperty("prefix")
        val prefix: String? = null,

        @field:JsonProperty("status")
        val status: Int? = null
    )

    /** 部门条目 */
    data class DepartmentItem(
        @field:JsonProperty("name")
        val name: String? = null,

        @field:JsonProperty("path")
        val path: String? = null
    )

    /** 身份源绑定条目 */
    data class BindingItem(
        @field:JsonProperty("connector_type")
        val connectorType: String? = null,

        /** 掩码后的第三方账号标签 */
        @field:JsonProperty("account_label")
        val accountLabel: String? = null
    )
}
