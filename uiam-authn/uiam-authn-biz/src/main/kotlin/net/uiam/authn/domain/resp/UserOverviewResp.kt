package net.uiam.authn.domain.resp

/**
 * 用户首页 Dashboard 汇总响应。
 *
 * @param appCount 当前用户可见的应用数量（来自 [net.uiam.authn.service.AppVisibilityService]）
 * @param security 安全状态概览
 */
data class UserOverviewResp(
    val appCount: Int,
    val security: SecurityOverview,
) {
    /**
     * 安全状态概览。
     *
     * @param passwordSet 是否已设置密码（存在 PASSWORD 凭证）
     * @param mfaEnabled 是否启用 MFA（存在活跃 MFA 凭证）
     * @param activeSessionCount 当前活跃会话数
     */
    data class SecurityOverview(
        val passwordSet: Boolean,
        val mfaEnabled: Boolean,
        val activeSessionCount: Int,
    )
}
