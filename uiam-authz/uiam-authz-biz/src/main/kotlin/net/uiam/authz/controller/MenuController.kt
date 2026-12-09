package net.uiam.authz.controller

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.req.MenuSaveReq
import net.uiam.authz.domain.resp.MenuResp
import net.uiam.authz.service.MenuService
import net.uiam.core.controller.BaseController
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters

/**
 * 菜单管理 Controller
 *
 * 提供菜单的增删改查接口
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
@Tag(name = "📋 菜单管理", description = "系统菜单和导航管理")
@RestController
@RequestMapping("/sysv1/menus")
open class MenuController(
    private val menuService: MenuService
) : BaseController() {

    /**
     * 获取菜单树
     *
     * GET /sysv1/menus/tree
     */
    @Operation(summary = "获取菜单树", description = "获取完整的菜单树形结构")
    @GetMapping("/tree")
    fun getMenuTree(): PageResult<MenuResp> {
        return menuService.getMenuTreeResps().toPageAll()
    }

    /**
     * 获取菜单分页列表
     *
     * GET /sysv1/menus
     *
     * 标准参数：q(关键词)/filter(RSQL)/sort/page/size；page_num/page_size/label/state
     * 为兼容旧参数，与标准参数合并而非互斥。
     */
    @Operation(
        summary = "获取菜单列表",
        description = "分页查询菜单列表。标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "page_num/page_size/label/state 为兼容旧参数，与标准参数合并而非互斥"
    )
    @GetMapping
    fun getMenuPage(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(name = "page_num", required = false) pageNumLegacy: Long?,
        @RequestParam(name = "page_size", required = false) pageSizeLegacy: Long?,
        @RequestParam(required = false) label: String?,
        @RequestParam(required = false) state: Int?
    ): PageResult<MenuResp> {
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                label?.takeIf { it.isNotBlank() }?.let { "label==*$it*" },
                state?.let { "state==$it" }
            )
        )
        return menuService.getMenuRespPageByFilter(
            filter = effectiveFilter,
            q = q,
            sort = sort,
            pageNum = PageRequests.clampPage(page ?: pageNumLegacy),
            // size 缺省 20（clampSize 兜底）；显式传 size 时优先于 legacy page_size
            pageSize = PageRequests.clampSize(size ?: pageSizeLegacy)
        )
    }

    /**
     * 获取菜单详情
     *
     * GET /sysv1/menus/{id}
     */
    @Operation(summary = "获取菜单详情", description = "根据ID获取菜单详情")
    @GetMapping("/{id}")
    fun getMenuById(@PathVariable id: String): MenuResp {
        return menuService.getRespByIdentifier(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "菜单不存在: $id")
    }

    /**
     * 创建菜单
     *
     * POST /sysv1/menus
     */
    @Operation(summary = "创建菜单", description = "创建新菜单")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["menu:create"])
    fun createMenu(@RequestBody menu: MenuSaveReq): MenuResp {
        return menuService.create(menu)
    }

    /**
     * 更新菜单
     *
     * PUT /sysv1/menus/{id}
     */
    @Operation(summary = "更新菜单", description = "更新菜单信息")
    @PutMapping("/{id}")
    @RequiresPermission(value = ["menu:update"])
    fun updateMenu(
        @PathVariable id: String,
        @RequestBody menu: MenuSaveReq
    ): MenuResp {
        return menuService.update(id, menu)
    }

    /**
     * 删除菜单
     *
     * DELETE /sysv1/menus/{id}
     */
    @Operation(summary = "删除菜单", description = "删除指定菜单")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["menu:delete"])
    fun deleteMenu(@PathVariable id: String) {
        val count = menuService.delete(id)
    }

    /**
     * 批量更改菜单状态
     *
     * PUT /sysv1/menus/changeState
     */
    @Operation(summary = "批量更改状态", description = "批量更改菜单状态")
    @PutMapping("/changeState")
    @RequiresPermission(value = ["menu:update"])
    fun changeMenuState(@RequestBody request: Map<String, Any>): Map<String, String> {
        @Suppress("UNCHECKED_CAST")
        val ids = (request["ids"] as List<String>).map { it.toString() }
        val state = (request["state"] as Number).toInt()

        val count = menuService.changeState(ids, state)
        return mapOf("message" to "成功更新 $count 个菜单状态")
    }

    /**
     * 获取菜单权限列表
     *
     * GET /sysv1/menus/permission-list
     */
    @Operation(summary = "获取权限列表", description = "获取所有可用的权限标识")
    @GetMapping("/permission-list")
    fun getPermissionList(): PageResult<String> {
        return (menuService.getPermissionList()).toPageAll()
    }

    /**
     * 旧 camelCase 路径（弃用窗口；REST 标准：路径段 kebab-case）
     *
     * GET /sysv1/menus/permissionList
     */
    @Deprecated("改用 GET /sysv1/menus/permission-list（kebab-case），本路径将在一个发布周期后移除")
    @Operation(summary = "获取权限列表（旧路径，已弃用）")
    @GetMapping("/permissionList")
    fun getPermissionListLegacy(): PageResult<String> {
        return getPermissionList()
    }
}
