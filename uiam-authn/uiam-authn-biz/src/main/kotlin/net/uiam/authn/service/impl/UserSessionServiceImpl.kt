package net.uiam.authn.service.impl

import net.uiam.authn.service.IUserSessionService
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.repository.SpaceRepository
import org.slf4j.LoggerFactory
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.stereotype.Service

/**
 * 用户会话服务实现
 *
 * 使用单层 Membership 模型
 *
 * @author UIAM Team
 */
@Service
class UserSessionServiceImpl(
    private val jwtDecoder: JwtDecoder,
    private val membershipRepository: MembershipRepository,
    private val tenantRepository: TenantRepository,
    private val spaceRepository: SpaceRepository
) : IUserSessionService {

    private val logger = LoggerFactory.getLogger(UserSessionServiceImpl::class.java)

    companion object {
        private const val CLAIM_USER_ID = "user_id"
    }

    override fun getUserByToken(token: String): Map<String, Any>? {
        return try {
            val jwt: Jwt = jwtDecoder.decode(token)

            val membershipId = jwt.claims[CLAIM_USER_ID]?.toString()
            val membershipEntity = if (!membershipId.isNullOrBlank()) {
                val parsedId = membershipId.toLongOrNull() ?: return null
                membershipRepository.findMembershipById(parsedId)
            } else {
                val username = jwt.subject
                if (username.isNullOrBlank()) {
                    logger.warn("Token missing required claim: user_id or subject")
                    return null
                }

                membershipRepository.findMembershipByUsername(username)
            }

            if (membershipEntity == null) {
                logger.warn("Membership not found in database: membershipId={}, subject={}", membershipId, jwt.subject)
                return null
            }

            val tenant = membershipEntity.tenantId?.let { tenantRepository.findTenantById(it) }
            val space = membershipEntity.spaceId?.let { spaceRepository.findSpaceById(it) }

            val result: Map<String, Any?> = mapOf(
                "id" to (membershipEntity.uuid ?: ""),
                "tenantId" to (tenant?.uuid ?: ""),
                "tenantCode" to (tenant?.code ?: ""),
                "tenantName" to tenant?.name,
                "spaceId" to (space?.uuid ?: ""),
                "spaceName" to space?.name,
                "username" to (membershipEntity.username ?: ""),
                "nickname" to (membershipEntity.displayName ?: ""),
                "email" to membershipEntity.email,
                "mobile" to membershipEntity.phone,
                "avatar" to membershipEntity.avatarUrl,
                "status" to membershipEntity.status,
                "expiresAt" to (jwt.expiresAt?.epochSecond ?: 0L),
                "membershipInternalId" to (membershipEntity.id ?: 0L),
                "locked" to false
            )

            return result.mapValues { it.value ?: "" }
        } catch (ex: Exception) {
            logger.error("Failed to decode JWT token: ${ex.message}", ex)
            null
        }
    }
}
