package net.uiam.authn.service.impl

import net.uiam.authn.domain.resp.TokenRevocationResp
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.authn.service.ITokenRevocationService
import net.uiam.protocol.oidc.service.IActiveTokenService
import org.slf4j.LoggerFactory
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.jwt.BadJwtException
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.stereotype.Service
import java.time.Duration

/**
 * Token 撤销服务实现
 *
 * 提供 Token 撤销功能，支持：
 * - 撤销 Access Token
 * - 撤销 Refresh Token
 * - 清除用户所有活跃 Token（强制登出）
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
@Service
open class TokenRevocationServiceImpl(
    private val jwtDecoder: JwtDecoder,
    private val tokenBlacklistService: ITokenBlacklistService,
    private val activeTokenService: IActiveTokenService,
    // 005/006：单端登出必须连坐授权记录——只拉黑 access jti 时，refresh 在 TTL 内
    // 仍可换出全新 jti 的 access（黑名单形同虚设）。可空以便裁剪部署与单测构造
    private val authorizationService: OAuth2AuthorizationService? = null,
    // 007：全端登出复用主体级撤销（jti 拉黑 + 按 principal 删授权记录 + 事件）——
    // 此前只清活跃桶索引，对 JWT 无强制力。可空以便裁剪部署与单测构造
    private val subjectTokenRevocationService: net.uiam.authn.service.ISubjectTokenRevocationService? = null,
    private val membershipRepository: net.uiam.core.repository.MembershipRepository? = null
) : ITokenRevocationService, net.uiam.authn.service.OidcLogoutTokenRevoker {

    /** 006：end_session 撤销端口——复用 /v1/logout 同款撤销语义（黑名单 + 链失效）。 */
    override fun revoke(rawAccessToken: String) {
        revokeToken(rawAccessToken)
    }

    private val logger = LoggerFactory.getLogger(TokenRevocationServiceImpl::class.java)

    companion object {
        private const val DEFAULT_TTL_SECONDS = 7 * 24 * 60 * 60L // 7天
    }

    /**
     * 撤销 Token 并登出用户
     */
    override fun revokeToken(token: String): TokenRevocationResp {
        return try {
            // 解析 JWT
            val jwt: Jwt = jwtDecoder.decode(token)
            val jti = jwt.id ?: jwt.claims["jti"]?.toString()
            val userId = jwt.subject ?: jwt.claims["sub"]?.toString()
                ?: jwt.claims["user_id"]?.toString()

            if (jti == null) {
                logger.warn("Token missing JTI claim")
                return TokenRevocationResp(
                    success = false,
                    message = "Token 缺少 JTI 声明"
                )
            }

            // 计算剩余有效期
            val expiresAt = jwt.expiresAt
            val ttl = if (expiresAt != null) {
                val seconds = Duration.between(
                    java.time.Instant.now(),
                    expiresAt
                ).seconds
                if (seconds > 0) Duration.ofSeconds(seconds) else null
            } else {
                Duration.ofSeconds(DEFAULT_TTL_SECONDS)
            }

            // 加入黑名单
            tokenBlacklistService.blacklistOnLogout(jti, ttl)

            // 005/006：撤销关联授权记录（invalidated=true）——掐断 refresh 链。
            // 不撤的话 refresh 在 TTL 内仍可换新 access（新 jti 天然绕过黑名单），
            // /v1/refresh 的 invalidated 校验（TokenServiceImpl 步骤 3）靠这里闭合
            invalidateAuthorization(token)

            logger.info("Token revoked successfully: jti={}, userId={}", jti, userId)

            TokenRevocationResp(
                success = true,
                message = "Token 已撤销",
                userId = userId,
                tokenJti = jti
            )
        } catch (ex: BadJwtException) {
            logger.error("Invalid JWT token: ${ex.message}")
            TokenRevocationResp(
                success = false,
                message = "无效的 Token"
            )
        } catch (ex: Exception) {
            logger.error("Failed to revoke token: ${ex.message}", ex)
            TokenRevocationResp(
                success = false,
                message = "撤销 Token 失败: ${ex.message}"
            )
        }
    }

    /**
     * 按 access token 反查授权记录并置 invalidated（保留记录供审计，refresh 侧校验生效）。
     * 尽力而为：查不到（如纯 /v1/login 的会话型 token 无授权记录）或服务缺失时只告警不阻断登出。
     */
    private fun invalidateAuthorization(accessToken: String) {
        val service = authorizationService ?: return
        runCatching {
            service.findByToken(accessToken, OAuth2TokenType.ACCESS_TOKEN)?.let { authorization ->
                val invalidated: OAuth2Authorization = OAuth2Authorization.from(authorization)
                    .attribute("invalidated", true)
                    .build()
                service.save(invalidated)
                logger.info(
                    "Authorization invalidated on logout: authorizationId={}, principal={}",
                    authorization.id, authorization.principalName
                )
            }
        }.onFailure {
            logger.warn("Failed to invalidate authorization on logout: {}", it.message)
        }
    }

    /**
     * 强制登出用户（撤销该用户的所有 Token）
     */
    override fun revokeAllUserTokens(userId: Long): TokenRevocationResp {
        return try {
            val revoked = kickAllSessions(userId, reason = "global_logout")

            logger.info("All tokens revoked for user: userId={}, authorizationRows={}", userId, revoked)

            TokenRevocationResp(
                success = true,
                message = "用户所有 Token 已撤销",
                userId = userId.toString()
            )
        } catch (ex: Exception) {
            logger.error("Failed to revoke all tokens for user: userId={}, error={}", userId, ex.message, ex)
            TokenRevocationResp(
                success = false,
                message = "撤销 Token 失败: ${ex.message}",
                userId = userId.toString()
            )
        }
    }

    /**
     * 通过 Token JTI 撤销 Token
     */
    override fun revokeTokenByJti(userId: Long, tokenJti: String): TokenRevocationResp {
        return try {
            // 加入黑名单，使用默认 TTL
            tokenBlacklistService.addToBlacklist(
                tokenJti,
                "admin_revoke",
                Duration.ofSeconds(DEFAULT_TTL_SECONDS)
            )

            // 从活跃列表中移除
            activeTokenService.removeToken(userId, tokenJti)

            logger.info("Token revoked by JTI: userId={}, jti={}", userId, tokenJti)

            TokenRevocationResp(
                success = true,
                message = "Token 已撤销",
                userId = userId.toString(),
                tokenJti = tokenJti
            )
        } catch (ex: Exception) {
            logger.error("Failed to revoke token by JTI: userId={}, jti={}, error={}", userId, tokenJti, ex.message, ex)
            TokenRevocationResp(
                success = false,
                message = "撤销 Token 失败: ${ex.message}",
                userId = userId.toString(),
                tokenJti = tokenJti
            )
        }
    }

    /**
     * 因密码修改撤销用户所有 Token
     */
    override fun revokeTokensOnPasswordChange(userId: Long): TokenRevocationResp {
        return try {
            kickAllSessions(userId, reason = "password_change")

            logger.info("All tokens revoked due to password change: userId={}", userId)

            TokenRevocationResp(
                success = true,
                message = "密码已修改，所有 Token 已撤销",
                userId = userId.toString()
            )
        } catch (ex: Exception) {
            logger.error("Failed to revoke tokens on password change: userId={}, error={}", userId, ex.message, ex)
            TokenRevocationResp(
                success = false,
                message = "撤销 Token 失败: ${ex.message}",
                userId = userId.toString()
            )
        }
    }

    /**
     * 全端踢出（007）：jti 拉黑 + 按 principal 删授权记录（refresh 链断）+ 清活跃桶索引。
     * 主体级撤销复用 018 的 revokeMembershipTokens（跨租户——principal 删除不分桶）；
     * 撤销服务缺失（裁剪部署）时退化为仅清当前租户活跃桶（旧行为）。
     *
     * @return 删除的授权记录条数（撤销服务不可用时 0）
     */
    private fun kickAllSessions(userId: Long, reason: String): Int {
        val revocation = subjectTokenRevocationService ?: run {
            logger.warn("SubjectTokenRevocationService unavailable, fallback to active-bucket cleanup only (user {})", userId)
            activeTokenService.clearAllTokens(userId)
            return 0
        }
        val membership = membershipRepository?.findMembershipById(userId)
        val revoked = runCatching {
            revocation.revokeMembershipTokens(
                tenantId = membership?.tenantId ?: 0L,
                membershipId = userId,
                username = membership?.username,
                membershipUuid = membership?.uuid
            )
        }.onFailure { logger.error("Kick-all sessions failed for user {}: {}", userId, it.message) }.getOrDefault(0)

        // 活跃桶索引兜底清理（principal 名与桶键可能不同源，如 social-client 签发）
        activeTokenService.clearAllTokens(userId)
        return revoked
    }
}
