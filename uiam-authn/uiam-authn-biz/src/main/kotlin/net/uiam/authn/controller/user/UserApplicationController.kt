package net.uiam.authn.controller.user

import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.domain.UserLaunchContext
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.entity.ApplicationTypeVocabulary
import net.uiam.authn.domain.query.UserApplicationQuery
import net.uiam.authn.domain.resp.ApplicationLaunchResp
import net.uiam.authn.domain.resp.UserApplicationResp
import net.uiam.authn.domain.enums.AppProtocol
import net.uiam.authn.repository.AppGroupMemberRepository
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.AppVisibilityService
import net.uiam.authn.service.IApplicationLaunchService
import net.uiam.authn.support.CurrentUserHelper
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.AppGroupRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.audit.annotation.AuditIgnore
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.json.JacksonUtils

/**
 * 用户端应用面板 + SSO 启动（V2，基于应用可见性算法）。
 *
 * 重写 `/v1/user/applications`：不再返回租户下全部应用，而是先由
 * [AppVisibilityService.listVisibleAppIds] 算出当前用户可见的应用 id 集合，
 * 再据此拉取应用详情。仅读 + 启动，不提供 CRUD（端用户无权增删改应用）。
 *
 * launch 链路（app-protocol-adapter Task 5）：控制器只做可见性校验 + 当前用户上下文组装，
 * 协议分发（OIDC/LINK/HEADER → REDIRECT，SAML/LDAP_SERVER → 不可启动）委托
 * [IApplicationLaunchService]，返回类型化 [ApplicationLaunchResp]（不再返回裸 Map）。
 *
 * 路径前缀：`/v1/user/applications`
 *
 * @author UIAM Team
 */
@Tag(name = "🔌 我的应用", description = "用户端应用面板 + SSO 启动")
@RestController("userApplicationControllerV2")
@RequestMapping("/v1/user/applications")
class UserApplicationController(
    private val currentUserHelper: CurrentUserHelper,
    private val appVisibilityService: AppVisibilityService,
    private val applicationRepository: ApplicationRepository,
    private val appGroupMemberRepository: AppGroupMemberRepository,
    private val appGroupRepository: AppGroupRepository,
    private val membershipRepository: MembershipRepository,
    private val applicationLaunchService: IApplicationLaunchService,
) {

    /**
     * 列出当前用户可见的应用。
     *
     * - `limit` 存在时（Dashboard 常用应用）：返回前 `limit` 条，不分页。
     * - 否则：在可见集合内分页，可选按 `groupId`/`keyword` 过滤。
     *
     * 可见集合为空 → 空页。可见集合很小，分页在内存中完成（v1 权衡）。
     */
    @GetMapping
    fun listApplications(query: UserApplicationQuery): PageResult<UserApplicationResp> {
        val ctx = currentUserHelper.getCurrentUserContext()
        val visibleIds = appVisibilityService.listVisibleAppIds(ctx)
        val pageNum = query.pageNum ?: 1L
        val pageSize = query.pageSize ?: 20L

        if (visibleIds.isEmpty()) {
            return PageResult.of(emptyList(), 0L, pageNum, pageSize)
        }

        val groupInternalId = query.groupId?.let {
            appGroupRepository.findByUuid(it)?.id
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "应用分组不存在: $it")
        }
        val all = fetchAndFilter(ctx.tenantId, visibleIds, groupInternalId, query.keyword)

        val limit = query.limit
        if (limit != null && limit > 0) {
            val top = all.take(limit.toInt())
            return PageResult.of(top, top.size.toLong(), 1L, limit)
        }

        val safeSize = if (pageSize <= 0) 20L else pageSize
        val safeCurrent = if (pageNum <= 0) 1L else pageNum
        val fromIndex = ((safeCurrent - 1) * safeSize).toInt().coerceAtLeast(0)
        val toIndex = (fromIndex + safeSize.toInt()).coerceAtMost(all.size)
        val page = if (fromIndex <= all.size) all.subList(fromIndex, toIndex) else emptyList()
        return PageResult.of(page, all.size.toLong(), safeCurrent, safeSize)
    }

    /**
     * 查询单个应用详情。不可见 → 403；不存在 → 404。
     */
    @GetMapping("/{id}")
    fun getApplication(@PathVariable id: String): UserApplicationResp {
        val appId = id.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效应用ID: $id")
        return loadVisibleApp(id, appId).toResp()
    }

    /**
     * SSO 启动。返回类型化 [ApplicationLaunchResp]（非 302 跳转），前端按 binding 自行处理；
     * 协议不可启动 → 业务异常（APPLICATION_NOT_LAUNCHABLE），不再静默返回 launchUrl=null。
     * 不可见 → 403；不存在 → 404。
     */
    @PostMapping("/{id}/launch")
    @AuditIgnore
    fun launch(@PathVariable id: String): ApplicationLaunchResp {
        val appId = id.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效应用ID: $id")
        val app = loadVisibleApp(id, appId)
        val ctx = currentUserHelper.getCurrentUserContext()
        val membership = membershipRepository.findMembershipById(ctx.membershipId)
        val user = UserLaunchContext(
            userId = ctx.membershipId.toString(),
            username = membership?.username.orEmpty(),
            email = membership?.email,
        )
        return applicationLaunchService.launch(ctx.tenantId.toString(), app, user)
    }

    /**
     * 旧形态（弃用窗口）：GET launch（GET 有副作用）将在一个发布周期后移除（REST 标准 R3 §1.2）
     */
    @Deprecated("改用 POST /v1/user/applications/{id}/launch，本路径将在一个发布周期后移除")
    @GetMapping("/{id}/launch")
    @AuditIgnore
    fun launchLegacy(@PathVariable id: String): ApplicationLaunchResp {
        return launch(id)
    }

    // ================================ Internal ================================

    private companion object {
        /** OIDC 应用可启动所必需的授权类型（Task 6 Addendum 1：M2M-only 应用置灰）。 */
        const val AUTHORIZATION_CODE_GRANT = "authorization_code"
    }

    /**
     * 校验应用可见并返回应用实体；不可见抛 403，缺失/软删抛 404。
     */
    private fun loadVisibleApp(id: String, appId: Long): ApplicationEntity {
        val ctx = currentUserHelper.getCurrentUserContext()
        val visibleIds = appVisibilityService.listVisibleAppIds(ctx)
        if (appId !in visibleIds) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "无权访问此应用: $id")
        }
        return applicationRepository.findAppById(appId)?.takeIf { it.deletedAt == null }
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "应用不存在: $id")
    }

    /**
     * 拉取可见应用并按 groupId/keyword 过滤，返回按创建时间倒序的响应列表。
     *
     * 一期在内存中过滤：可见集合较小（策略白名单默认）。
     * `groupId` 过滤：取该分组下的应用 id，与可见集合求交集后再查详情。
     */
    private fun fetchAndFilter(
        tenantId: Long,
        visibleIds: Set<Long>,
        groupId: Long?,
        keyword: String?,
    ): List<UserApplicationResp> {
        val effectiveIds: Set<Long> = if (groupId != null) {
            val groupAppIds = appGroupMemberRepository
                .findAppIdsByGroupIds(tenantId, listOf(groupId))[groupId]
                .orEmpty()
                .toSet()
            visibleIds.intersect(groupAppIds)
        } else {
            visibleIds
        }
        if (effectiveIds.isEmpty()) return emptyList()

        val entities = applicationRepository.findAppsByIds(tenantId, effectiveIds)
        var filtered = entities.asSequence()
        if (!keyword.isNullOrBlank()) {
            val kw = keyword.trim()
            filtered = filtered.filter {
                it.name?.contains(kw, ignoreCase = true) == true ||
                    it.clientId?.contains(kw, ignoreCase = true) == true
            }
        }
        return filtered.sortedByDescending { it.createdAt }.map { it.toResp() }.toList()
    }

    /**
     * 是否可启动 SSO，由应用协议推导（app-protocol-adapter Task 5/6 Addendum）：
     * - SAML / LDAP_SERVER 不可启动（后续版本提供）；未知协议 fail-closed（与
     *   [IApplicationLaunchService] 分发一致）。
     * - OIDC：还须注册的 allowedGrantTypes 含 `authorization_code`（Task 6 Addendum 1）——
     *   仅 client_credentials 的存量 M2M 应用回到按钮置灰；未注册授权类型按 fail-closed 置灰。
     * - LINK / HEADER：启动不经过 OAuth 授权端点（直跳 homeUrl），不要求 grant_types。
     * 列表/详情页仅用于按钮置灰；真正的启动守卫在 launch 端点。
     */
    private fun isLaunchable(app: ApplicationEntity): Boolean {
        val protocol = AppProtocol.fromCode(app.protocol) ?: return false
        if (protocol == AppProtocol.SAML || protocol == AppProtocol.LDAP_SERVER) return false
        if (protocol == AppProtocol.OIDC) {
            return parseGrantTypes(app.allowedGrantTypes).contains(AUTHORIZATION_CODE_GRANT)
        }
        return true
    }

    /** 解析 JSON 数组字符串（allowedGrantTypes）；空值/坏 JSON → 空列表（同 TokenExchangeServiceImpl 惯例）。 */
    private fun parseGrantTypes(json: String?): List<String> {
        if (json.isNullOrBlank()) return emptyList()
        return try {
            JacksonUtils.parseList(json, String::class.java) ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    private fun ApplicationEntity.toResp(): UserApplicationResp {
        return UserApplicationResp(
            id = (id ?: 0L).toString(),
            clientId = clientId,
            name = name ?: clientName,
            // 028：品牌列已落地（06-authn/016），回填跳转卡片展示
            logoUri = logoUrl,
            homeUri = homeUrl,
            type = ApplicationTypeVocabulary.toExternal(type),
            protocol = protocol,
            status = status,
            visibility = UserApplicationResp.VisibilityInfo(
                source = "POLICY",
                expiresAt = null,
                reason = "应用可见性策略匹配"
            ),
            sso = UserApplicationResp.SsoInfo(
                launchable = isLaunchable(this),
                // 启动 URL 一律经 launch 端点按协议现算（Task 5 起），列表页不再预览
                launchUrl = null
            )
        )
    }
}
