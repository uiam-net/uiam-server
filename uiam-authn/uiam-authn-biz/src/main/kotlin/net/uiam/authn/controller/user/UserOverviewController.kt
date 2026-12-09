package net.uiam.authn.controller.user

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.domain.resp.UserOverviewResp
import net.uiam.authn.repository.CredentialRepository
import net.uiam.authn.service.AppVisibilityService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.ISessionManagementService
import net.uiam.authn.support.CurrentUserHelper

/**
 * 用户端首页 Dashboard 汇总。
 *
 * 聚合多源只读数据，供前端首页渲染：
 * - 应用数：委托 [AppVisibilityService.listVisibleAppIds] 取可见应用集合大小。
 * - 安全状态：复用 [net.uiam.authn.controller.ProfileController] 与
 *   [net.uiam.authn.controller.SessionManagementController] 已有的查询路径，
 *   不重写业务逻辑。
 *
 * 路径前缀：`/v1/user/overview`
 *
 * @author UIAM Team
 */
@Tag(name = "🏠 Dashboard", description = "用户端首页汇总")
@RestController("userOverviewController")
@RequestMapping("/v1/user/overview")
class UserOverviewController(
    private val currentUserHelper: CurrentUserHelper,
    private val appVisibilityService: AppVisibilityService,
    private val credentialBaseService: ICredentialBaseService,
    private val credentialStore: CredentialRepository,
    private val sessionManagementService: ISessionManagementService,
) {

    @GetMapping
    @Operation(summary = "首页汇总", description = "返回可见应用数 + 安全状态（密码/MFA/活跃会话）")
    fun getOverview(): UserOverviewResp {
        val ctx = currentUserHelper.getCurrentUserContext()
        val membershipId = ctx.membershipId

        val appCount = appVisibilityService.listVisibleAppIds(ctx).size
        return UserOverviewResp(
            appCount = appCount,
            security = UserOverviewResp.SecurityOverview(
                passwordSet = isPasswordSet(membershipId),
                mfaEnabled = isMfaEnabled(membershipId),
                activeSessionCount = countActiveSessions(membershipId),
            ),
        )
    }

    // ================================ Internal（委托现有 Service） ================================

    /**
     * 是否已设置密码：与 [net.uiam.authn.controller.ProfileController.getProfile]
     * 同源——查询是否存在 PASSWORD 类型的凭证。
     */
    private fun isPasswordSet(membershipId: Long): Boolean =
        credentialBaseService.getByMembershipId(membershipId, "PASSWORD") != null

    /**
     * 是否启用 MFA：与 [net.uiam.authn.controller.ProfileController] 的
     * `hasActiveMfa` 同源——统计活跃 MFA 凭证数量 > 0。
     */
    private fun isMfaEnabled(membershipId: Long): Boolean =
        credentialStore.countActiveMfaByMembershipId(membershipId) > 0

    /**
     * 当前活跃会话数：委托 [ISessionManagementService.getSessionCount]（与
     * [net.uiam.authn.controller.SessionManagementController] 同源数据）。
     */
    private fun countActiveSessions(membershipId: Long): Int =
        sessionManagementService.getSessionCount(membershipId).toInt()
}
