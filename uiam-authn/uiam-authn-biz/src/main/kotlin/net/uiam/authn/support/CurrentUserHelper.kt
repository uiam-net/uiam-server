package net.uiam.authn.support

import org.slf4j.LoggerFactory
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.stereotype.Component
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository

/**
 * 当前用户上下文
 */
data class UserCurrentContext(
    val membershipId: Long,
    val identityId: Long,
    val tenantId: Long,
    val spaceId: Long,
)

/**
 * 统一获取当前登录用户上下文的入口。
 *
 * JWT access_token 中只有 `membership_id`（user_id 与其同值），真正的 identityId
 * 需通过反查 membership 得到。后续所有用户端 Controller/Service 统一依赖本 helper。
 */
@Component
class CurrentUserHelper(
    private val membershipRepository: MembershipRepository,
) {

    private val logger = LoggerFactory.getLogger(CurrentUserHelper::class.java)

    fun getCurrentUserContext(): UserCurrentContext {
        val membershipId = extractMembershipIdFromJwt()
        val membership = membershipRepository.findMembershipById(membershipId)
            ?: run {
                logger.warn("membership not found for current-user context: membershipId={}", membershipId)
                throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "当前用户不存在或已失效")
            }
        return UserCurrentContext(
            membershipId = membershipId,
            identityId = membership.identityId
                ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "membership 缺少 identityId"),
            tenantId = RequestContext.requireTenantId(),
            spaceId = RequestContext.requireSpaceId(),
        )
    }

    private fun extractMembershipIdFromJwt(): Long {
        val auth = SecurityContextHolder.getContext().authentication
        if (auth is JwtAuthenticationToken) {
            val membershipId = auth.token.claims["membership_id"]?.toString()?.toLongOrNull()
            if (membershipId != null) return membershipId
            // 兜底：旧 token 的 user_id 实际也是 membershipId
            val userId = auth.token.claims["user_id"]?.toString()?.toLongOrNull()
            if (userId != null) return userId
        }
        return throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "未认证：缺少 membership_id")
    }
}
