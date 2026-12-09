package net.uiam.authn.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authn.repository.OAuth2Repository
import net.uiam.authn.service.IOAuth2TokenService
import java.time.LocalDateTime

/**
 * OAuth2 Token 查询服务实现
 *
 * @author UIAM Team
 * @since 2026-03-28
 */
@Service
class OAuth2TokenServiceImpl(
    private val oAuth2Store: OAuth2Repository
) : IOAuth2TokenService {

    private val logger = LoggerFactory.getLogger(OAuth2TokenServiceImpl::class.java)

    override fun listActiveTokensByClient(clientId: String): List<Map<String, Any>> {
        logger.info("查询客户端的有效Token: clientId={}", clientId)

        // 先查询所有记录（包括已过期的，用于调试）
        val allAuthorizations = oAuth2Store.listAuthzByClientIdWithAccessToken(clientId)

        logger.info("客户端 {} 总共有 {} 条授权记录（包括已过期）", clientId, allAuthorizations.size)

        // 打印所有记录的详细信息（调试用）
        allAuthorizations.forEach { auth ->
            logger.info("  - 授权记录: id={}, principalName={}, grantType={}, accessTokenExpiresAt={}",
                auth.id, auth.principalName, auth.authorizationGrantType, auth.accessTokenExpiresAt)
        }

        // 查询该客户端的所有有效 Token（未过期的 Access Token）
        val authorizations = oAuth2Store.listAuthzByClientIdActiveAccessToken(clientId, LocalDateTime.now())

        logger.info("客户端 {} 共有 {} 个有效Token（未过期）", clientId, authorizations.size)

        // 转换为返回格式
        return authorizations.map { auth ->
            mapOf(
                "id" to (auth.uuid ?: ""),
                "username" to (auth.principalName ?: ""),
                "grantType" to (auth.authorizationGrantType ?: ""),
                "scopes" to (auth.authorizedScopes ?: ""),
                "accessTokenIssuedAt" to (auth.accessTokenIssuedAt?.toString() ?: ""),
                "accessTokenExpiresAt" to (auth.accessTokenExpiresAt?.toString() ?: ""),
                "refreshTokenIssuedAt" to (auth.refreshTokenIssuedAt?.toString() ?: ""),
                "refreshTokenExpiresAt" to (auth.refreshTokenExpiresAt?.toString() ?: ""),
                "tokenType" to (auth.accessTokenType ?: "Bearer")
            )
        }
    }
}
