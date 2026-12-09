package net.uiam.dept.controller

import net.uiam.authz.annotation.RequiresPermission
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import net.uiam.dept.domain.req.AssignGroupRolesReq
import net.uiam.dept.domain.req.CreateUserGroupReq
import net.uiam.dept.domain.req.UpdateUserGroupReq
import net.uiam.dept.domain.resp.GroupRoleItemResp
import net.uiam.dept.domain.resp.UserGroupResp
import net.uiam.dept.search.UserGroupRsqlFilterAdapter
import net.uiam.dept.service.IUserGroupService
import net.uiam.dept.service.impl.UserGroupServiceImpl

/**
 * 用户组管理 Controller
 *
 * 提供租户级别的用户组管理 API：
 * - 用户组 CRUD 操作
 * - 成员管理
 * - 分页查询
 *
 * 路径前缀：/v1/user-groups
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
@Tag(name = "👥 用户组管理", description = "用户组 CRUD、成员管理")
@RestController
@RequestMapping("/v1/user-groups")
class UserGroupController(
    // 注入具体实现（同 core 的 TenantConfigController 先例）：RSQL 过滤入口
    // listPageByFilter 携带 jOOQ 类型，不进 uiam-dept-api 的 IUserGroupService 契约
    private val userGroupService: UserGroupServiceImpl
) {

    private val logger = org.slf4j.LoggerFactory.getLogger(UserGroupController::class.java)

    /**
     * 查询用户组列表（分页，统一查询标准）
     *
     * GET /v1/user-groups?q=xx&filter=type==static&sort=-created_at&page=1&size=20
     */
    @GetMapping
    @Operation(
        summary = "查询用户组列表",
        description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "page_num/page_size/keyword 为兼容旧参数，与标准参数合并而非互斥；" +
            "space_id 为空间作用域基线（legacy 语义），不是 filter selector"
    )
    fun listUserGroups(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(name = "page_num", defaultValue = "1") pageNum: Long,
        @RequestParam(name = "page_size", defaultValue = "20") pageSize: Long,
        @RequestParam(required = false) keyword: String?,
        @RequestParam(name = "space_id", required = false) spaceId: String?
    ): PageResult<UserGroupResp> {
        val tenantId = RequestContext.requireTenantId().toString().toLongOrNull()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID")
        logger.debug("查询用户组列表: tenantId={}, spaceId={}, keyword={}", tenantId, spaceId, q ?: keyword)

        val extra = listOfNotNull(
            UserGroupRsqlFilterAdapter.parse(filter),
            UserGroupRsqlFilterAdapter.keyword(q ?: keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }

        return userGroupService.listPageByFilter(
            tenantId = tenantId,
            spaceId = spaceId,
            extraCondition = extra,
            orderBy = UserGroupRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        )
    }

    /**
     * 查询用户组详情
     *
     * GET /v1/user-groups/{id}
     */
    @GetMapping("/{id}")
    @Operation(summary = "查询用户组详情", description = "查询指定用户组的详细信息")
    fun getUserGroup(
        @Parameter(description = "用户组ID") @PathVariable("id") id: String
    ): UserGroupResp {
        logger.debug("查询用户组详情: id={}", id)

        return userGroupService.getByUuid(id)
            ?: throw NoSuchElementException("用户组不存在: $id")
    }

    /**
     * 创建用户组
     *
     * POST /v1/user-groups
     */
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @Operation(summary = "创建用户组", description = "创建新的用户组")
    fun createUserGroup(@RequestBody request: CreateUserGroupReq): UserGroupResp {
        logger.info("创建用户组: name={}, code={}", request.name, request.code)
        // tenantId（uuid）缺省时由服务层回退会话租户
        return userGroupService.create(request)
    }

    /**
     * 获取用户组统计
     *
     * GET /v1/user-groups/stats
     */
    @GetMapping("/stats")
    @Operation(summary = "获取用户组统计", description = "获取用户组统计信息")
    fun getUserGroupStats(
        @RequestParam(name = "space_id", required = false) spaceId: String?
    ): Map<String, Any?> {
        val tenantId = RequestContext.requireTenantId().toString().toLongOrNull()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID")
        logger.debug("获取用户组统计: tenantId={}, spaceId={}", tenantId, spaceId)

        return userGroupService.getStats(tenantId, spaceId)
    }

    /**
     * 查询用户组成员列表
     *
     * GET /v1/user-groups/{id}/members
     */
    @GetMapping("/{id}/members")
    @Operation(summary = "查询用户组成员", description = "查询指定用户组的成员列表")
    fun listGroupMembers(
        @Parameter(description = "用户组ID") @PathVariable("id") id: String
    ): PageResult<net.uiam.dept.domain.resp.UserGroupMemberResp> {
        logger.debug("查询用户组成员: groupId={}", id)

        return (userGroupService.listMembersByUuid(id)).toPageAll()
    }
}

/**
 * 系统管理员 - 用户组管理 Controller
 *
 * 提供系统管理员级别的用户组管理功能
 *
 * 路径前缀：/sysv1/user-groups
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
@Tag(name = "👥 系统管理员-用户组管理", description = "系统管理员级别的用户组 CRUD、成员管理")
@RestController
@RequestMapping("/sysv1/user-groups")
class SysUserGroupController(
    private val userGroupService: IUserGroupService
) {

    private val logger = org.slf4j.LoggerFactory.getLogger(SysUserGroupController::class.java)

    /**
     * 查询用户组详情
     *
     * GET /sysv1/user-groups/{id}
     */
    @GetMapping("/{id}")
    @Operation(summary = "查询用户组详情", description = "查询指定用户组的详细信息")
    fun getUserGroup(
        @Parameter(description = "用户组ID") @PathVariable("id") id: String
    ): UserGroupResp {
        logger.debug("查询用户组详情: id={}", id)

        return userGroupService.getByUuid(id)
            ?: throw NoSuchElementException("用户组不存在: $id")
    }

    /**
     * 更新用户组
     *
     * PUT /sysv1/user-groups/{id}
     */
    @PutMapping("/{id}")
    @RequiresPermission(value = ["system:user_group:update"])
    @Operation(summary = "更新用户组", description = "更新指定用户组的信息")
    fun updateUserGroup(
        @Parameter(description = "用户组ID") @PathVariable("id") id: String,
        @RequestBody request: UpdateUserGroupReq
    ): UserGroupResp {
        logger.info("更新用户组: id={}, name={}", id, request.name)

        return userGroupService.updateByUuid(id, request)
    }

    /**
     * 删除用户组
     *
     * DELETE /sysv1/user-groups/{id}
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["system:user_group:delete"])
    @Operation(summary = "删除用户组", description = "删除指定的用户组")
    fun deleteUserGroup(
        @Parameter(description = "用户组ID") @PathVariable("id") id: String
    ): Map<String, Any> {
        logger.info("删除用户组: id={}", id)

        userGroupService.deleteByUuid(id)

        return mapOf(
            "success" to true,
            "message" to "用户组删除成功"
        )
    }

    /**
     * 添加用户到用户组
     *
     * POST /sysv1/user-groups/{id}/users
     */
    @PostMapping("/{id}/users")
    @RequiresPermission(value = ["system:user_group:update"])
    @Operation(summary = "添加用户到用户组", description = "将用户添加到指定用户组")
    fun addUsersToGroup(
        @Parameter(description = "用户组ID") @PathVariable("id") id: String,
        @RequestBody request: Map<String, Any>
    ): Map<String, Any> {
        @Suppress("UNCHECKED_CAST")
        val userIds = (request["userIds"] as? List<String>)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "userIds 不能为空")

        logger.info("添加用户到用户组: groupId={}, userCount={}", id, userIds.size)

        val addedCount = userGroupService.addUsers(id, userIds)

        return mapOf(
            "success" to true,
            "message" to "成功添加 $addedCount 个用户",
            "addedCount" to addedCount
        )
    }

    /**
     * 从用户组移除用户
     *
     * DELETE /sysv1/user-groups/{id}/users
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}/users")
    @RequiresPermission(value = ["system:user_group:delete"])
    @Operation(summary = "从用户组移除用户", description = "从指定用户组中移除用户")
    fun removeUsersFromGroup(
        @Parameter(description = "用户组ID") @PathVariable("id") id: String,
        @RequestBody request: Map<String, Any>
    ): Map<String, Any> {
        @Suppress("UNCHECKED_CAST")
        val userIds = (request["userIds"] as? List<String>)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "userIds 不能为空")

        logger.info("从用户组移除用户: groupId={}, userCount={}", id, userIds.size)

        val removedCount = userGroupService.removeUsers(id, userIds)

        return mapOf(
            "success" to true,
            "message" to "成功移除 $removedCount 个用户",
            "removedCount" to removedCount
        )
    }

    /**
     * 分配角色给用户组
     *
     * POST /sysv1/user-groups/{id}/roles
     */
    @PostMapping("/{id}/roles")
    @RequiresPermission(value = ["system:user_group:update"])
    @Operation(summary = "分配角色", description = "为用户组分配角色")
    fun assignRole(
        @Parameter(description = "用户组ID") @PathVariable("id") id: String,
        @RequestBody req: AssignGroupRolesReq
    ): Map<String, Boolean> {
        req.roleIds.forEach { roleId ->
            userGroupService.assignRole(id, roleId)
        }
        return mapOf("success" to true)
    }

    /**
     * 移除用户组角色
     *
     * DELETE /sysv1/user-groups/{id}/roles
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}/roles")
    @RequiresPermission(value = ["system:user_group:delete"])
    @Operation(summary = "移除角色", description = "移除用户组的指定角色")
    fun removeRole(
        @Parameter(description = "用户组ID") @PathVariable("id") id: String,
        @RequestBody req: AssignGroupRolesReq
    ): Map<String, Boolean> {
        req.roleIds.forEach { roleId ->
            userGroupService.removeRole(id, roleId)
        }
        return mapOf("success" to true)
    }

    /**
     * 获取用户组角色
     *
     * GET /sysv1/user-groups/{id}/roles
     */
    @GetMapping("/{id}/roles")
    @Operation(summary = "获取用户组角色", description = "查询用户组已分配的角色列表")
    fun getGroupRoles(
        @Parameter(description = "用户组ID") @PathVariable("id") id: String
    ): PageResult<GroupRoleItemResp> {
        return userGroupService.getGroupRoles(id).toPageAll()
    }
}
