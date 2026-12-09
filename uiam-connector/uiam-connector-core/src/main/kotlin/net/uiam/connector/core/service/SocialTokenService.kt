package net.uiam.connector.core.service

import org.springframework.beans.factory.annotation.Autowired
import org.springframework.stereotype.Service
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.service.ITokenService
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository

/**
 * 社交登录 token 装配（资源方客户登录批次 P1-3）
 *
 * identity → 空间所在租户的活跃 membership → 按 "{tenantCode}-login-client" 签发 JWT。
 * 先写 RequestContext（tenant/space），使 JwtTokenCustomizer 发出 tenant_code/space_id/
 * tier/space_code；openid/unionid/identity_uuid 经 generateToken extraClaims 下发
 * （资源方首登匹配依赖）。clientId 必须显式传——默认 "social-client" 从未种子
 * （见 UserContextController 同款注释）。
 */
@Service
open class SocialTokenService {

    @Autowired lateinit var spaceRepository: SpaceRepository
    @Autowired lateinit var tenantRepository: TenantRepository
    @Autowired lateinit var membershipRepository: MembershipRepository

    // 与 SocialLoginService 的跨模块可选装配约定一致（uiam-authn-biz 仅整机装配时在场）
    @Autowired(required = false)
    var tokenService: ITokenService? = null

    data class SocialSession(
        val space: SpaceEntity,
        val tenant: TenantEntity?,
        val membership: MembershipEntity?,
    )

    /** 空间所在租户内该 identity 的活跃 membership；同租户多空间时优先命中当前空间 */
    open fun resolveSession(spaceId: Long, identityId: Long): SocialSession {
        val space = spaceRepository.findSpaceById(spaceId)
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间不存在: $spaceId")
        val membership = space.tenantId?.let { tenantId ->
            membershipRepository.listMembershipsByIdentity(identityId)
                .filter { it.tenantId == tenantId && it.status == MembershipEntity.STATUS_ACTIVE }
                .sortedByDescending { it.spaceId == space.id }
                .firstOrNull()
        }
        val tenant = space.tenantId?.let { tenantRepository.findTenantById(it) }
        return SocialSession(space, tenant, membership)
    }

    open fun issue(
        space: SpaceEntity,
        tenant: TenantEntity,
        membership: MembershipEntity,
        identityUuid: String,
        socialUser: SocialUserInfo,
    ): AuthTokenResp {
        val ts = tokenService ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "Token 服务未装配")
        val tenantId = tenant.id ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户缺少 id")
        val spaceId = space.id ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "空间缺少 id")
        val membershipId = membership.id ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "成员关系缺少 id")

        RequestContext.setTenant(tenantId, tenant.code ?: "")
        RequestContext.setSpace(spaceId, space.tier, space.code)

        val extraClaims = buildMap {
            put("identity_uuid", identityUuid)
            put("openid", socialUser.providerUserId)
            socialUser.unionId?.takeIf { it.isNotBlank() }?.let { put("unionid", it) }
        }

        return ts.generateToken(
            userId = membershipId,
            username = membership.username ?: "",
            tenantCode = tenant.code,
            tenantId = tenantId,
            tenantName = tenant.name,
            clientId = "${tenant.code ?: "system"}-login-client",
            extraClaims = extraClaims,
        )
    }
}
