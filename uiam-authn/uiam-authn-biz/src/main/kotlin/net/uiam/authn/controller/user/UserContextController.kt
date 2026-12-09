package net.uiam.authn.controller.user

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.domain.req.SwitchContextReq
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.domain.resp.UserContextResp
import net.uiam.authn.domain.resp.UserSpaceResp
import net.uiam.authn.domain.resp.UserTenantResp
import net.uiam.authn.service.ITokenService
import net.uiam.authn.support.CurrentUserHelper
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.ref.IdentityRef
import net.uiam.core.domain.ref.SpaceRef
import net.uiam.core.domain.ref.TenantRef
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository

/**
 * 租户/空间两级切换器后端。
 *
 * 4 个端点：
 * - [listTenants]: 当前用户可访问的去重租户列表（带 isPrimary/accessLevel）。D1 下
 *   identity 不跨企业，数据源为自然键（用户名/邮箱/手机号）跨租户聚合，与登录
 *   跨租户发现同口径——同一自然键在其他租户的活跃 membership 即视为可切换企业。
 * - [listSpaces]: 某租户下当前 identity 可访问的空间列表。
 * - [getCurrentContext]: 当前 membership/tenant/space 上下文。
 * - [switchContext]: 校验目标 membership 有效后，重签 access_token（携带新的 membership_id）。
 *
 * 对外契约一律 uuid：租户/空间路径参数收 uuid，上下文/列表返回 uuid 与 Ref 小对象
 * （tenant/space 带 code+name，identity 带登录名），雪花 id 只在服务端内部流转。
 *
 * Token 重签说明：委托 [ITokenService.generateToken]，与 `IdentityLoginServiceImpl` 登录走同一路径。
 * `TokenServiceImpl` 在无 OAuth2 AuthorizationServerContext 时会自建兜底上下文，因此可在普通 REST
 * 端点中直接调用；新签发的 JWT 的 `membership_id` claim 即为传入的 `userId`（目标 membership id）。
 * 切换前会把目标 tenant/space 写入 `RequestContext`，使 JWT customizer 把目标空间信息嵌入新 token。
 *
 * @author UIAM Team
 */
@Tag(name = "🔄 上下文切换", description = "租户/空间两级切换")
@RestController("userContextController")
@RequestMapping("/v1/user")
class UserContextController(
    private val currentUserHelper: CurrentUserHelper,
    private val membershipRepository: MembershipRepository,
    private val tenantRepository: TenantRepository,
    private val spaceRepository: SpaceRepository,
    private val identityRepository: IdentityRepository,
    private val tokenService: ITokenService,
) {

    // ================================ 1. 租户列表 ================================

    @GetMapping("/tenants")
    @Operation(summary = "当前用户可访问的租户列表", description = "按租户去重，含 isPrimary/accessLevel；uuid 为租户唯一标识")
    fun listTenants(): PageResult<UserTenantResp> {
        val ctx = currentUserHelper.getCurrentUserContext()
        // D1：identity 只归属单一租户，listMembershipsByIdentity 恒等于当前租户；
        // 跨租户切换器改为自然键（用户名/邮箱/手机号）聚合——与登录跨租户发现
        // （loginAcrossTenants/getAvailableTenants）同口径。自然键取当前 membership
        // 行（token 上下文只携带内部 id，不含自然键）。
        val current = membershipRepository.findMembershipById(ctx.membershipId)
        val memberships = (
            current?.username?.let { membershipRepository.listMembershipsByUsername(it) }.orEmpty() +
                current?.email?.let { membershipRepository.listMembershipsByEmail(it) }.orEmpty() +
                current?.phone?.let { membershipRepository.listMembershipsByPhone(it) }.orEmpty()
            )
            .filter { it.status == MembershipEntity.STATUS_ACTIVE && it.tenantId != null }
            .distinctBy { it.id }
        // 按内部 tenantId 去重：同一自然键在同一租户下可能有多条 membership（多空间）；
        // 停用租户不展示（与 switchTenant 的目标租户校验一致）
        return memberships
            .groupBy { it.tenantId!! }
            .mapNotNull { (tenantId, tenantMemberships) ->
                val tenant = tenantRepository.findTenantById(tenantId)
                    ?.takeIf { it.isEnabled() }
                    ?: return@mapNotNull null
                UserTenantResp(
                    uuid = tenant.uuid ?: "",
                    tenantCode = tenant.code ?: "",
                    tenantName = tenant.name ?: "",
                    isPrimary = tenantMemberships.any { it.isPrimary == true },
                    accessLevel = deriveAccessLevel(tenantMemberships),
                )
            }
            .toPageAll()
    }

    // ================================ 2. 空间列表 ================================

    @GetMapping("/tenants/{tenantId}/spaces")
    @Operation(summary = "某租户下当前用户可访问的空间", description = "路径 tenantId 为租户 uuid；同时按租户与 identity 的 membership 过滤")
    fun listSpaces(@PathVariable tenantId: String): PageResult<UserSpaceResp> {
        val tenant = tenantRepository.findTenantByUuid(tenantId)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "目标租户不存在: $tenantId")
        val ctx = currentUserHelper.getCurrentUserContext()
        val memberships = membershipRepository.listMembershipsByIdentity(ctx.identityId)
            .filter { it.tenantId == tenant.id && it.spaceId != null }

        // 同一空间可能有多条 membership（不同身份），按 spaceId 去重
        val seenSpaceIds = mutableSetOf<Long>()
        return memberships
            .filter { seenSpaceIds.add(it.spaceId!!) }
            .map { m ->
                val space = spaceRepository.findSpaceById(m.spaceId!!)
                UserSpaceResp(
                    uuid = space?.uuid ?: "",
                    spaceCode = space?.code ?: "",
                    spaceName = space?.name ?: "",
                    isPrimary = m.isPrimary == true,
                )
            }
            .toPageAll()
    }

    // ================================ 3. 当前上下文 ================================

    @GetMapping("/context")
    @Operation(summary = "当前租户/空间/membership 上下文", description = "关联对象为 Ref 小对象（uuid + 可读字段）")
    fun getCurrentContext(): UserContextResp {
        val ctx = currentUserHelper.getCurrentUserContext()
        val membership = membershipRepository.findMembershipById(ctx.membershipId)
        val tenant = tenantRepository.findTenantById(ctx.tenantId)
        val space = spaceRepository.findSpaceById(ctx.spaceId)
        val identity = ctx.identityId.let { identityRepository.findIdentityById(it) }
        return UserContextResp(
            tenant = TenantRef(
                uuid = tenant?.uuid ?: "",
                code = tenant?.code,
                name = tenant?.name,
            ),
            space = SpaceRef(
                uuid = space?.uuid ?: "",
                code = space?.code,
                name = space?.name,
            ),
            identity = IdentityRef(
                uuid = identity?.uuid ?: "",
                username = membership?.username,
            ),
            membershipId = membership?.uuid ?: "",
        )
    }

    // ================================ 4. 切换上下文 ================================

    @PostMapping("/context")
    @Operation(
        summary = "切换当前租户/空间上下文",
        description = "校验目标 membership 有效后重签 access_token（携带新 membership_id）；请求体 tenantId/spaceId 为 uuid"
    )
    fun switchContext(@Valid @RequestBody req: SwitchContextReq): SwitchContextResult {
        val ctx = currentUserHelper.getCurrentUserContext()

        // 解析目标租户/空间（uuid → 内部 id）
        val tenant = tenantRepository.findTenantByUuid(req.tenantId)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "目标租户不存在: ${req.tenantId}")
        val space = spaceRepository.findSpaceByUuid(req.spaceId)
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "目标空间不存在: ${req.spaceId}")

        // (a) 目标 membership 必须属于当前 identity 且匹配 (tenantId, spaceId)
        val target = membershipRepository.listMembershipsByIdentity(ctx.identityId)
            .firstOrNull { it.tenantId == tenant.id && it.spaceId == space.id }
            ?: throwError(
                ErrorCodeEnum.ACCESS_DENIED,
                "在该租户/空间下无有效成员关系"
            )
        // (b) 必须 STATUS_ACTIVE
        if (target.status != MembershipEntity.STATUS_ACTIVE) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "目标成员关系已禁用")
        }

        val membershipInternalId = target.id
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "目标成员关系缺少 id")

        // 把目标 tenant/space 写入 RequestContext，使 JwtTokenCustomizer 把目标空间信息
        // （space_id/tier/space_code）嵌入新签发的 token。
        RequestContext.setTenant(tenant.id!!, tenant.code ?: "")
        RequestContext.setSpace(space.id!!, space.tier, space.code)

        // 解析目标租户的 login-client（与 IdentityLoginServiceImpl 登录路径保持一致）。
        // 默认 clientId 是 "social-client"，但该 client 从未在 DB 中种子（仅
        // "{tenantCode}-login-client" 会被种子，见 SystemInitService/TenantInitializationService），
        // 因此必须显式传入，否则 generateToken 会抛 "Client not found: social-client" → HTTP 500。
        val loginClientId = "${tenant.code ?: "system"}-login-client"
        // identity_uuid 锚点：MembershipEntity.identityId 是内部 Long，经 IdentityRepository
        // 解析 IdentityEntity.uuid——与 MembershipResp.identityId 的装配口径一致（resolveIdentityUuid；
        // 同 getCurrentContext 的 identity uuid 解析方式）
        val identityUuid = target.identityId
            ?.let { identityRepository.findIdentityById(it)?.uuid }
        val tokenResp = tokenService.generateToken(
            userId = membershipInternalId,
            username = target.username ?: "",
            tenantCode = tenant.code,
            tenantId = tenant.id,
            tenantName = tenant.name,
            clientId = loginClientId,
            extraClaims = buildMap {
                identityUuid?.takeIf { it.isNotBlank() }?.let { put("identity_uuid", it) }
            }
        )

        return SwitchContextResult(
            accessToken = tokenResp.accessToken,
            refreshToken = tokenResp.refreshToken,
            tokenType = tokenResp.tokenType,
            expiresIn = tokenResp.expiresIn,
            membershipId = target.uuid ?: "",
            tenantId = req.tenantId,
            spaceId = req.spaceId,
        )
    }

    // ================================ Helpers ================================

    /**
     * accessLevel 推导：一期统一 FULL。二期可按 member_type 判定
     * （EXTERNAL → READONLY，其余 → FULL）。当前 [MembershipEntity.MEMBER_TYPE_EXTERNAL]
     * 视为只读属于产品决策，待确认后启用，故此处先全部返回 FULL。
     */
    private fun deriveAccessLevel(tenantMemberships: List<MembershipEntity>): String = "FULL"
}

/**
 * `POST /v1/user/context` 的响应：重签后的 token + 新上下文（uuid）。
 */
data class SwitchContextResult(
    val accessToken: String,
    val refreshToken: String?,
    val tokenType: String,
    val expiresIn: Long,
    val membershipId: String,
    val tenantId: String,
    val spaceId: String,
)
