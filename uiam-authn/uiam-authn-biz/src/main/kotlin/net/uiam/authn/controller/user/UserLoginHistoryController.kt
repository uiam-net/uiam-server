package net.uiam.authn.controller.user

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.domain.resp.UserLoginHistoryResp
import net.uiam.authn.repository.LoginAttemptRepository
import net.uiam.authn.support.CurrentUserHelper
import net.uiam.core.repository.MembershipRepository

/**
 * 用户端登录历史（只读）。
 *
 * 读取 `security_login_attempts` 表，返回当前用户的最近登录尝试记录，
 * 供前端安全 Tab 展示。
 *
 * 路径前缀：`/v1/user/security/login-history`
 *
 * @author UIAM Team
 */
@Tag(name = "🔒 安全", description = "登录历史")
@RestController("userLoginHistoryController")
@RequestMapping("/v1/user/security/login-history")
class UserLoginHistoryController(
    private val currentUserHelper: CurrentUserHelper,
    private val membershipRepository: MembershipRepository,
    private val loginAttemptRepository: LoginAttemptRepository,
) {

    @GetMapping
    @Operation(summary = "登录历史", description = "返回当前用户最近的登录尝试记录")
    fun listHistory(
        @RequestParam(defaultValue = "20") limit: Int,
    ): PageResult<UserLoginHistoryResp> {
        val ctx = currentUserHelper.getCurrentUserContext()
        val membership = membershipRepository.findMembershipById(ctx.membershipId)
        val username = membership?.username ?: return emptyList<UserLoginHistoryResp>().toPageAll()

        val effectiveLimit = limit.coerceIn(1, MAX_LIMIT)
        return loginAttemptRepository
            .listByUsername(username, ctx.tenantId, effectiveLimit)
            .map(::toResp)
            .toPageAll()
    }

    private fun toResp(
        e: net.uiam.authn.domain.entity.LoginAttemptEntity,
    ): UserLoginHistoryResp = UserLoginHistoryResp(
        attemptTime = e.attemptTime,
        ipAddress = e.ipAddress,
        userAgent = e.userAgent,
        success = e.success,
        failureReason = e.failureReason,
        loginType = e.loginType,
    )

    private companion object {
        /** 单次查询上限，防止滥用拉取全量记录。 */
        private const val MAX_LIMIT = 100
    }
}
