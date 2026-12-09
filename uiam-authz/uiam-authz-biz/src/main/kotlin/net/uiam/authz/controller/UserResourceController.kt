package net.uiam.authz.controller

import net.uiam.authz.domain.resp.UserResourcesResp
import net.uiam.authz.service.IPermissionService
import net.uiam.authz.service.MenuService
import net.uiam.core.context.UserContext
import net.uiam.core.domain.enums.ErrorCodeEnum.AUTHENTICATION_FAILED
import net.uiam.core.exception.throwError
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.security.SecurityRequirement
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

/**
 * 用户资源控制器
 *
 * 提供当前登录用户的统一资源查询接口，包括：
 * - 权限列表（用于功能控制）
 * - 菜单列表（用于导航显示，已根据权限过滤）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Tag(name = "👤 用户资源", description = "当前登录用户的权限和菜单")
@RestController
@RequestMapping("/v1/user")
class UserResourceController(
    private val permissionService: IPermissionService,
    private val menuService: MenuService
) {

    /**
     * 获取当前用户的资源（权限 + 菜单）
     *
     * 从 UserContext 中获取当前用户ID，然后查询：
     * 1. 用户的所有权限（用于按钮控制、API 访问控制）
     * 2. 用户可见的菜单（根据权限过滤）
     *
     * @return 用户资源（权限 + 菜单）
     */
    @Operation(
        summary = "获取当前用户资源",
        description = """
        获取当前登录用户的所有资源，包括：
        1. permissions: 功能权限列表（用于按钮控制、API 访问控制）
        2. menus: 导航菜单列表（已根据权限过滤，rule 字段为 null 的菜单为公共菜单）

        需要 JWT Token 认证
        """,
        security = [SecurityRequirement(name = "bearerAuth")]
    )
    @GetMapping("/resources")
    fun getUserResources(): UserResourcesResp {
        println("=== 🎯 UserResourceController.getUserResources called ===")

        // 从 UserContext 获取当前用户ID
        val userContext = UserContext.get()
        println("userContext.userId: ${userContext.userId}")
        println("userContext.tenantCode: ${userContext.tenantCode}")

        // 获取用户ID
        val userId = userContext.userId
            ?: throwError(AUTHENTICATION_FAILED, "用户未登录或登录已过期")

        // 1. 获取用户权限
        println("📋 获取用户权限, userId: $userId")
        val permissions = permissionService.getUserPermissions(userId)
        println("✅ 权限数量: ${permissions.size}")

        // 2. 获取用户菜单（从数据库查询并根据权限过滤）
        val permissionCodes = permissions.map { it.code }.toSet()
        val menus = menuService.getMenusByPermissions(permissionCodes)
        println("✅ 菜单数量: ${menus.size}")

        return UserResourcesResp(
            permissions = permissions,
            menus = menus
        )
    }
}
