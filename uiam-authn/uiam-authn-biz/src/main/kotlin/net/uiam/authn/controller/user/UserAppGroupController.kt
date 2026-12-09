package net.uiam.authn.controller.user

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.domain.resp.UserAppGroupResp
import net.uiam.authn.repository.AppGroupMemberRepository
import net.uiam.authn.service.AppVisibilityService
import net.uiam.authn.support.CurrentUserHelper
import net.uiam.core.repository.AppGroupRepository

/**
 * 用户端可见应用分组（V2）。
 *
 * 列出当前租户下、且**包含当前用户可见应用**的分组。每个分组只暴露 id/name/code 与
 * 当前用户可见的应用数（`appCount`），不含分组管理字段。可见性算法见
 * [AppVisibilityService]。
 *
 * 路径前缀：`/v1/user/app-groups`
 *
 * @author UIAM Team
 */
@Tag(name = "🔌 应用分组", description = "用户端可见的应用分组")
@RestController("userAppGroupController")
@RequestMapping("/v1/user/app-groups")
class UserAppGroupController(
    private val currentUserHelper: CurrentUserHelper,
    private val appVisibilityService: AppVisibilityService,
    private val appGroupMemberRepository: AppGroupMemberRepository,
    private val appGroupRepository: AppGroupRepository,
) {

    @GetMapping
    fun listGroups(): PageResult<UserAppGroupResp> {
        val ctx = currentUserHelper.getCurrentUserContext()
        val visibleAppIds = appVisibilityService.listVisibleAppIds(ctx)
        if (visibleAppIds.isEmpty()) return emptyList<UserAppGroupResp>().toPageAll()

        // 1. 租户下全部分组（分组数量有限，不分页）
        val groups = appGroupRepository.listByTenant(ctx.tenantId)
        if (groups.isEmpty()) return emptyList<UserAppGroupResp>().toPageAll()

        val groupIds = groups.mapNotNull { it.id }
        // 2. 分组 -> 应用映射（已按 tenant + soft-delete 过滤）
        val groupAppMap = appGroupMemberRepository.findAppIdsByGroupIds(ctx.tenantId, groupIds)

        // 3. 按 id 索引分组实体，便于取 name/code
        val groupById = groups.associateBy { it.id }

        // 4. 只返回与可见集合有交集的分组，appCount = 交集大小
        return (groupAppMap.mapNotNull { (groupId, appIds) ->
            val intersect = appIds.toSet().intersect(visibleAppIds)
            if (intersect.isEmpty()) return@mapNotNull null
            val entity = groupById[groupId] ?: return@mapNotNull null
            UserAppGroupResp(
                uuid = entity.uuid ?: "",
                name = entity.name,
                code = entity.code,
                appCount = intersect.size,
            )
        }.sortedByDescending { it.appCount }).toPageAll()
    }
}
