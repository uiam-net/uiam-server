package net.uiam.authn.service.impl

import com.nimbusds.jwt.JWTParser
import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authn.event.TokenRevokedEvent
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.repository.OAuth2Repository
import net.uiam.authn.service.ISubjectTokenRevocationService
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.core.repository.TenantRepository
import net.uiam.protocol.oidc.domain.entity.OAuth2AuthorizationEntity
import java.time.Duration

/**
 * 主体级 token 撤销实现（integration-scenarios 018/024/036）。
 *
 * 两手一起做：
 * 1. **授权记录删除**——refresh 链立即断（findByToken 查不到 → 400 invalid_grant），
 *    introspection 同步 active:false；
 * 2. **jti 黑名单**——资源侧本地验签（只查 Redis 黑名单）立即 401。
 *    黑名单 TTL 取 token 剩余有效期（从授权行的 access token 解出 exp），
 *    解析失败（opaque/历史无 jti token）只删记录不拉黑——token 自然过期兜底。
 *
 * @author UIAM Team
 */
@Service
open class SubjectTokenRevocationServiceImpl(
    private val oauth2Repository: OAuth2Repository,
    private val tokenBlacklistService: ITokenBlacklistService,
    private val activeTokenService: ActiveTokenServiceImpl,
    private val applicationRepository: ApplicationRepository,
    private val tenantRepository: TenantRepository,
    private val eventPublisher: ApplicationEventPublisher
) : ISubjectTokenRevocationService {

    private val log = LoggerFactory.getLogger(SubjectTokenRevocationServiceImpl::class.java)

    @Transactional(rollbackFor = [Exception::class])
    override fun revokeMembershipTokens(
        tenantId: Long,
        membershipId: Long,
        username: String?,
        membershipUuid: String?
    ): Int {
        val tenantCode = tenantRepository.findTenantById(tenantId)?.code

        // 1. 已知活跃 jti 先拉黑（/v1/login 与 password grant 签发时登记的活跃集合；
        //    无法逐一解出剩余期，用默认 TTL 兜底，过期自动清理）
        activeTokenService.getActiveTokensByTenant(membershipId, tenantCode ?: "default").forEach { jti ->
            runCatching { tokenBlacklistService.addToBlacklist(jti, "admin_revoke", null) }
                .onFailure { log.warn("blacklist active jti failed: {}", it.message) }
        }

        // 2. 按 principal_name 删授权记录（access + refresh 一并失效）
        // 2A：authorization_code 授权流主记录按 membershipUuid 入库，password grant 历史/直连按 username 入库；
        // 双键并集查询并按 row.id 去重，避免重叠命中导致重复删除或重复计数。
        val principalKeys = listOfNotNull(
            membershipUuid?.takeIf { it.isNotBlank() },
            username?.takeIf { it.isNotBlank() },
            membershipId.toString()
        ).distinct()

        val uniqueRows = linkedMapOf<Any, OAuth2AuthorizationEntity>()
        principalKeys.forEach { key ->
            oauth2Repository.listAuthzByPrincipalName(key).forEach { row ->
                if (belongsToMembership(row, tenantId, membershipId, membershipUuid)) {
                    val dedupKey: Any = row.id ?: System.identityHashCode(row)
                    uniqueRows.putIfAbsent(dedupKey, row)
                }
            }
        }

        var revoked = 0
        uniqueRows.values.forEach { row ->
            blacklistAccessToken(row.accessTokenValue)
            if (row.id != null && oauth2Repository.deleteAuthzById(row.id!!) > 0) revoked++
        }

        // 3. 撤销事件（webhook → 资源侧清缓存）
        publishSafely(
            TokenRevokedEvent(
                tenantId = tenantId,
                tenantCode = tenantCode,
                subjectType = "member",
                subjectUuid = membershipUuid,
                revokedCount = revoked,
                reason = "member_disabled"
            )
        )
        log.info("Revoked tokens for membership: tenantId={}, membershipId={}, rows={}", tenantId, membershipId, revoked)
        return revoked
    }

    private fun belongsToMembership(row: OAuth2AuthorizationEntity, tenantId: Long, membershipId: Long, membershipUuid: String?): Boolean {
        if (row.authorizationGrantType == "client_credentials") return false
        val claims = row.accessTokenValue?.let { runCatching { JWTParser.parse(it).jwtClaimsSet }.getOrNull() }
        val claimTenant = claims?.getClaim("tenant_id")?.toString()
        if (claimTenant != null && claimTenant != tenantId.toString()) return false
        val claimMember = (claims?.getClaim("membership_id") ?: claims?.getClaim("user_id"))?.toString()
        if (claimMember != null) return claimMember == membershipId.toString()
        val claimUuid = claims?.getClaim("membership_uuid")?.toString()
        if (claimUuid != null) return claimUuid == membershipUuid
        if (row.authorizationGrantType == "authorization_code" && membershipUuid != null && row.principalName == membershipUuid) return true
        // Legacy rows without member claims can only be attributed to a tenant-owned client.
        return row.registeredClientId?.toLongOrNull()?.let(applicationRepository::findAppById)?.tenantId == tenantId
    }

    @Transactional(rollbackFor = [Exception::class])
    override fun revokeClientTokens(registeredClientId: String): Int {
        val rows = oauth2Repository.listAuthzByClientId(registeredClientId)
        rows.forEach { row ->
            blacklistAccessToken(row.accessTokenValue)
            row.id?.let { oauth2Repository.deleteAuthzById(it) }
        }

        // 应用级撤销事件：registered_client_id 即 authn_applications.id
        val app = runCatching { applicationRepository.findAppById(registeredClientId.toLongOrNull() ?: -1L) }
            .getOrNull()
        if (app != null) {
            val tenantId = app.tenantId ?: 0L
            publishSafely(
                TokenRevokedEvent(
                    tenantId = tenantId,
                    tenantCode = tenantRepository.findTenantById(tenantId)?.code,
                    subjectType = "application",
                    subjectUuid = app.uuid,
                    revokedCount = rows.size,
                    reason = "application_revoked"
                )
            )
        }
        log.info("Revoked tokens for client: registeredClientId={}, rows={}", registeredClientId, rows.size)
        return rows.size
    }

    /**
     * 解析授权行 access token 的 jti + exp 写黑名单（TTL=剩余有效期）。
     * 无 jti / 非 JWT / 解析失败 / 已过期：静默跳过（记录删除本身已断 refresh 链；
     * 过期 token 不拉黑，避免无 TTL 的黑名单条目无限堆积）。
     */
    private fun blacklistAccessToken(tokenValue: String?) {
        if (tokenValue.isNullOrBlank()) return
        runCatching {
            val claims = JWTParser.parse(tokenValue).jwtClaimsSet
            val jti = claims.getClaim("jti")?.toString() ?: return
            val ttl = claims.expirationTime?.toInstant()?.let { exp ->
                Duration.between(java.time.Instant.now(), exp)
            } ?: return
            if (ttl.isNegative) return
            tokenBlacklistService.addToBlacklist(jti, "admin_revoke", ttl)
        }.onFailure { log.debug("skip blacklist (not a parseable JWT): {}", it.message) }
    }

    private fun publishSafely(event: TokenRevokedEvent) {
        runCatching { eventPublisher.publishEvent(event) }
            .onFailure { log.warn("publish TokenRevokedEvent failed: {}", it.message) }
    }
}
