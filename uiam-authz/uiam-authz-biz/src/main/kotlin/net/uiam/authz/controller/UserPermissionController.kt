package net.uiam.authz.controller

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.authz.service.IPermissionService
import net.uiam.core.context.UserContext
import net.uiam.core.domain.enums.ErrorCodeEnum.AUTHENTICATION_FAILED
import net.uiam.authz.domain.resp.PermissionResp
import net.uiam.core.exception.throwError
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.security.SecurityRequirement
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

/**
 * 用户权限控制器
 *
 * 提供当前登录用户的权限查询接口
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Tag(name = "👤 用户权限", description = "当前登录用户的权限查询")
@RestController
@RequestMapping("/v1/user")
class UserPermissionController(
    private val permissionService: IPermissionService
) {

    /**
     * 获取当前登录用户的权限列表
     *
     * 从 UserContext 中获取当前用户ID，然后查询该用户的所有权限
     *
     * @return 用户权限列表（扁平结构）
     */
    @Operation(
        summary = "获取当前用户权限",
        description = "获取当前登录用户的所有权限（需要 JWT Token）",
        security = [SecurityRequirement(name = "bearerAuth")]
    )
    @GetMapping("/permissions")
    fun getCurrentUserPermissions(): PageResult<PermissionResp> {
        println("=== 🎯 UserPermissionController.getCurrentUserPermissions called ===")

        // 从 UserContext 获取当前用户ID
        val userContext = UserContext.get()
        println("userContext.userId: ${userContext.userId}")
        println("userContext.tenantCode: ${userContext.tenantCode}")

        // 获取用户ID（Long 转 String）
        val userId = userContext.userId?.toString()
            ?: throwError(AUTHENTICATION_FAILED, "用户未登录或登录已过期")

        println("调用 permissionService.getUserPermissions, userId: $userId")
        val permissions = permissionService.getUserPermissions(
            userContext.userId ?: throwError(AUTHENTICATION_FAILED, "用户ID不能为空")
        )
        println("返回权限数量: ${permissions.size}")

        return permissions.toPageAll()
    }
}
