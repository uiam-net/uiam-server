package net.uiam.authn.service.impl

import org.slf4j.LoggerFactory
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.stereotype.Service
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.authn.service.ITokenService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IIdentityInternalService

/**
 * 会话内切换企业（integration-scenarios 004）
 *
 * 已持有有效 Bearer token 的用户免密换发目标租户 token——不重输密码、
 * 旧 token（access + refresh）立即失效、新 token claims 绑定目标租户。
 * 对齐既有 `AuthnController.switch` 的"校验成员关系 → 换发新会话 → 作废旧会话"语义。
 *
 * 安全边界：
 * - 当前 JWT 经全局 jwtDecoder 验签——无效/过期/已撤销 token 直接 401，不进入换发路径；
 * - **先校验后作废**：目标租户无 status=1 的成员关系（或租户停用）时抛业务错误，
 *   原 token 保持有效（不产生"校验失败连原会话都没了"的后果）；
 * - 旧 access jti 拉黑 + 旧授权记录置 invalidated（refresh 链就地掐断，
 *   不残留跨租户续期通道，与 005/006 批语义一致）；
 * - 新 token 的 user_id/membership_id 是**目标租户的 membership**（跨租户身份键切换），
 *   clientId 透传当前 token 的 azp（同一应用上下文，client 必然已注册）。
 *
 * @author UIAM Team
 */
@Service
open class TenantSwitchService(
    private val jwtDecoder: JwtDecoder,
    private val tokenService: ITokenService,
    private val tokenBlacklistService: ITokenBlacklistService,
    private val authorizationService: OAuth2AuthorizationService,
    private val membershipRepository: MembershipRepository,
    private val tenantRepository: TenantRepository,
    private val identityInternalService: IIdentityInternalService
) {

    private val logger = LoggerFactory.getLogger(TenantSwitchService::class.java)

    /**
     * 以当前 Bearer token 换发目标租户 token。
     *
     * @param bearerToken 当前 access token（已剥去 Bearer 前缀）
     * @param targetTenantCode 目标租户 code
     * @return token 响应 + 目标租户成员（响应 user 段装配用）
     */
    open fun switchTenant(bearerToken: String, targetTenantCode: String): SwitchTenantResult {
        // 1. 验当前 token（无效/过期/黑名单 → 401，不签发新 token）
        val jwt = try {
            jwtDecoder.decode(bearerToken)
        } catch (e: org.springframework.security.oauth2.jwt.JwtException) {
            logger.warn("Tenant switch rejected: current token invalid ({})", e.message)
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "当前 token 无效或已过期")
        }

        val currentMembershipId = jwt.claims["membership_id"]?.toString()?.toLongOrNull()
            ?: jwt.claims["user_id"]?.toString()?.toLongOrNull()
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "token 缺少成员身份")

        // 2. 目标租户存在且启用
        val targetTenant = tenantRepository.findTenantByCode(targetTenantCode)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "目标企业不存在: %s", targetTenantCode)
        throwError(targetTenant.status != 1, ErrorCodeEnum.OPERATION_NOT_ALLOWED, "目标企业已停用")

        // 3. 当前成员 → 目标租户 status=1 成员关系（校验失败时原 token 不受影响）
        val currentMembership = membershipRepository.findMembershipById(currentMembershipId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "当前成员关系不存在: %d", currentMembershipId)
        val targetMembership = findActiveMembershipInTarget(currentMembership, targetTenant.id, jwt)
            ?: throwError(
                ErrorCodeEnum.MEMBERSHIP_NOT_FOUND,
                "当前用户在目标企业无活跃成员关系: %s", targetTenantCode
            )

        // 4. 校验全部通过——现在才作废旧 token：access jti 拉黑 + 授权记录 invalidated（refresh 掐断）
        revokeCurrentSession(jwt, bearerToken)

        // 5. 以目标租户成员身份签发新 token（clientId 透传，同一应用上下文）
        val clientId = jwt.claims["client_id"]?.toString() ?: jwt.claims["azp"]?.toString()
        // identity_uuid 锚点：MembershipEntity.identityId 是内部 Long，经 IIdentityInternalService
        // 解析 IdentityEntity.uuid——与 MembershipResp.identityId 的装配口径一致（resolveIdentityUuid）
        val identityUuid = targetMembership.identityId
            ?.let { identityInternalService.getEntityById(it)?.uuid }
        val tokenResp = tokenService.generateToken(
            userId = targetMembership.id ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "目标成员关系缺少ID"),
            username = targetMembership.username ?: currentMembership.username ?: "user-${targetMembership.id}",
            tenantCode = targetTenant.code,
            tenantId = targetTenant.id,
            tenantName = targetTenant.name,
            clientId = clientId,
            scopes = null,
            extraClaims = buildMap {
                identityUuid?.takeIf { it.isNotBlank() }?.let { put("identity_uuid", it) }
            }
        )

        logger.info(
            "Tenant switched: membership {} -> {}, tenant {} -> {}, token re-issued",
            currentMembershipId, targetMembership.id, currentMembership.tenantId, targetTenant.id
        )
        return SwitchTenantResult(token = tokenResp, membership = targetMembership, tenant = targetTenant)
    }

    /** 切换结果：token + 目标租户成员 + 目标租户（响应与审计装配用） */
    data class SwitchTenantResult(
        val token: AuthTokenResp,
        val membership: net.uiam.core.domain.entity.MembershipEntity,
        val tenant: net.uiam.core.domain.entity.TenantEntity
    )

    /**
     * 目标租户的活跃成员关系。D1：identity 不跨企业，跨租户以自然键匹配——与登录
     * 跨租户聚合（loginAcrossTenants 的用户名/邮箱/手机号三键）同口径；identity
     * 关联仅作历史数据兜底（新模型下不同租户是不同 identity，恒不命中）。
     */
    private fun findActiveMembershipInTarget(
        currentMembership: net.uiam.core.domain.entity.MembershipEntity,
        targetTenantId: Long?,
        jwt: Jwt
    ): net.uiam.core.domain.entity.MembershipEntity? {
        if (targetTenantId == null) return null

        fun activeOf(m: net.uiam.core.domain.entity.MembershipEntity?) =
            m?.takeIf { it.status == MembershipEntity.STATUS_ACTIVE }

        // 历史数据兜底：跨租户同 identity 的老数据
        currentMembership.identityId?.let { identityId ->
            membershipRepository.listMembershipsByIdentity(identityId)
                .firstOrNull { it.tenantId == targetTenantId && it.status == MembershipEntity.STATUS_ACTIVE }
                ?.let { return it }
        }

        // 自然键三键匹配：当前成员的用户名/邮箱/手机号在目标租户下的活跃成员关系
        currentMembership.username?.let {
            activeOf(membershipRepository.findMembershipByTenantAndUsername(targetTenantId, it))?.let { m -> return m }
        }
        currentMembership.email?.let {
            activeOf(membershipRepository.findMembershipByTenantAndEmail(targetTenantId, it))?.let { m -> return m }
        }
        currentMembership.phone?.let {
            activeOf(membershipRepository.findMembershipByTenantAndPhone(targetTenantId, it))?.let { m -> return m }
        }
        // token subject 兜底（membership 行缺用户名的历史数据）
        jwt.subject?.let {
            activeOf(membershipRepository.findMembershipByTenantAndUsername(targetTenantId, it))?.let { m -> return m }
        }
        return null
    }

    /** 旧 access jti 拉黑（剩余 TTL）+ 授权记录 invalidated（refresh 就地失效） */
    private fun revokeCurrentSession(jwt: Jwt, tokenValue: String) {
        val jti = jwt.id ?: jwt.claims["jti"]?.toString()
        val expiresAt = jwt.expiresAt
        if (jti != null) {
            val ttl = expiresAt
                ?.let { java.time.Duration.between(java.time.Instant.now(), it) }
                ?.takeIf { !it.isNegative && !it.isZero }
            tokenBlacklistService.blacklistOnLogout(jti, ttl)
        }

        runCatching {
            authorizationService.findByToken(tokenValue, OAuth2TokenType.ACCESS_TOKEN)?.let { authorization ->
                authorizationService.save(
                    OAuth2Authorization.from(authorization).attribute("invalidated", true).build()
                )
            }
        }.onFailure { logger.warn("Failed to invalidate authorization on tenant switch: {}", it.message) }
    }
}
